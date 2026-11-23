//! S2-min-a unit half: the pure logic of `TikvAuthority`, with no TiKV involved. Never integration evidence
//! (INV-MD-46). The real-store half is `tests/tikv_authority.rs`.
//! - expectations: `next_revision` for absent, exact-revision and any, both halves;
//! - bounds: `WriteBuffer` admits up to the mutation count and byte budget, then refuses with `MD_BOUND_EXCEEDED`;
//! - `HeadCondition` against decoded heads, both halves;
//! - error mapping: each tikv-client class to its SEAM-03 code;
//! - namespace isolation, both halves, through CP-019's own key, stamp and decode path with two `for_test` scopes;
//! - §3.6.11 R8 on CP-019's write and read checks, both halves.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use nv_stx_errors::{Deadline, ErrorCode, ReconcileRef};
use nv_stx_metadata::authority::{
    ManifestPageKey, RecordDirectoryKey, RecordOwnerKey, TestScopeParts, TxnMode,
};
use nv_stx_metadata::records::record_directory::{
    ManifestPageBody, Placement, ProtectionState, RecordDirectoryEntry, RecordRepresentation,
    ReprTag,
};
use nv_stx_types::generation::{CredentialGeneration, NamespaceEpoch, PolicyGeneration};
use nv_stx_types::id::{BucketId, ClusterId, CredentialId, ManifestId, PrincipalId, RecordId};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::principal::{
    AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome, PrincipalKind,
};
use std::time::Duration;

fn code(e: &MdError) -> ErrorCode {
    e.code()
}

#[test]
fn next_revision_both_halves() {
    // PRESERVE
    assert_eq!(next_revision(None, Expect::Any).unwrap(), 1);
    assert_eq!(next_revision(Some(4), Expect::Any).unwrap(), 5);
    assert_eq!(next_revision(None, Expect::Absent).unwrap(), 1);
    assert_eq!(next_revision(Some(4), Expect::Revision(4)).unwrap(), 5);
    // DENY: a stale or wrong expectation is a conflict, never a write
    assert_eq!(
        code(&next_revision(Some(1), Expect::Absent).unwrap_err()),
        md::MD_CONFLICT
    );
    assert_eq!(
        code(&next_revision(Some(5), Expect::Revision(4)).unwrap_err()),
        md::MD_CONFLICT
    );
    assert_eq!(
        code(&next_revision(None, Expect::Revision(4)).unwrap_err()),
        md::MD_CONFLICT
    );
    assert_eq!(
        code(&next_revision(Some(u64::MAX), Expect::Any).unwrap_err()),
        md::MD_BOUND_EXCEEDED
    );
}

fn opts(max_mutations: u16, max_write_bytes: u32) -> TxnOptions {
    TxnOptions {
        mode: TxnMode::Pessimistic,
        max_mutations,
        max_write_bytes,
        deadline: Deadline::after(Instant::now(), Duration::from_secs(5)),
    }
}

#[test]
fn write_buffer_bounds() {
    let mut b = WriteBuffer::new(&opts(2, 100));
    b.admit(60).unwrap();
    b.muts.push(Mutation {
        key: vec![1],
        op: Op::Delete,
        expect: Expect::Any,
    });
    // DENY: past the byte budget
    assert_eq!(code(&b.admit(41).unwrap_err()), md::MD_BOUND_EXCEEDED);
    // PRESERVE: exactly at the budget
    b.admit(40).unwrap();
    b.muts.push(Mutation {
        key: vec![2],
        op: Op::Delete,
        expect: Expect::Any,
    });
    // DENY: past the mutation count
    assert_eq!(code(&b.admit(0).unwrap_err()), md::MD_BOUND_EXCEEDED);
    assert_eq!(b.len(), 2);
}

fn generation(n: u8) -> InternalGenerationId {
    let mut b = [n; 16];
    b[0] = 0x01;
    InternalGenerationId::from_bytes(b).unwrap()
}

fn head(current: Option<InternalGenerationId>, revision: u64) -> Versioned<ObjectHead> {
    Versioned {
        record: ObjectHead {
            current: current.map(|g| g.as_bytes().to_vec()).unwrap_or_default(),
            ..Default::default()
        },
        revision,
    }
}

#[test]
fn head_condition_both_halves() {
    let g = generation(7);
    let h = head(Some(g), 3);
    let tombstone = head(None, 4);
    // PRESERVE
    assert!(head_condition_holds(None, HeadCondition::Absent));
    assert!(head_condition_holds(
        Some(&tombstone),
        HeadCondition::Absent
    ));
    assert!(head_condition_holds(
        Some(&h),
        HeadCondition::CurrentGeneration(g)
    ));
    assert!(head_condition_holds(Some(&h), HeadCondition::Revision(3)));
    // DENY
    assert!(!head_condition_holds(Some(&h), HeadCondition::Absent));
    assert!(!head_condition_holds(
        Some(&h),
        HeadCondition::CurrentGeneration(generation(8))
    ));
    assert!(!head_condition_holds(
        None,
        HeadCondition::CurrentGeneration(g)
    ));
    assert!(!head_condition_holds(Some(&h), HeadCondition::Revision(2)));
    assert!(!head_condition_holds(None, HeadCondition::Revision(3)));
}

#[test]
fn client_errors_map_to_their_seam_03_class() {
    use tikv_client::Error as E;
    let id = CommitId::from_bytes([0x5C; 16]).unwrap();
    let undetermined = E::UndeterminedError(Box::new(E::StringError("lost".into())));
    // an undetermined commit with a marker is ambiguous and carries the commit ID to reconcile (INV-MD-60)
    let a = map_client_error(&undetermined, Some(&id));
    assert_eq!(code(&a), md::MD_AMBIGUOUS_COMMIT);
    assert_eq!(
        a.reconcile(),
        Some(&ReconcileRef::Commit {
            commit_id: u128::from_be_bytes(*id.as_bytes())
        })
    );
    // without a marker nothing was committed (commit(None) refuses writes): no unknown effect without an identity
    let n = map_client_error(&undetermined, None);
    assert_eq!(code(&n), md::MD_QUORUM_UNAVAILABLE);
    assert!(n.reconcile().is_none());
    assert_eq!(
        code(&map_client_error(&E::KeyError(Box::default()), None)),
        md::MD_CONFLICT
    );
    assert_eq!(
        code(&map_client_error(&E::DuplicateKeyInsertion, None)),
        md::MD_CONFLICT
    );
    // a lost region or leader is a quorum loss, never success or a fallback (INV-MD-18)
    assert_eq!(
        code(&map_client_error(&E::RegionError(Box::default()), None)),
        md::MD_QUORUM_UNAVAILABLE
    );
    assert_eq!(
        code(&map_client_error(&E::NoCurrentRegions, None)),
        md::MD_QUORUM_UNAVAILABLE
    );
    assert_eq!(
        code(&map_client_error(&E::StringError("x".into()), None)),
        md::MD_AUTHORITY_UNAVAILABLE
    );
}

/// A retaken lock is counted, and the counts go out on the first retake and then at most once per report interval,
/// each line carrying the counts since the previous one.
#[test]
fn retaken_locks_are_counted_and_reported_at_most_once_per_interval() {
    let r = Retaken::new();
    assert_eq!(r.note(Duration::from_micros(1_500)), Some((1, 1_500)));
    assert_eq!(r.note(Duration::from_micros(500)), None);
    assert_eq!(r.note(Duration::from_micros(250)), None);
    // the interval has not passed (a test runs in far less than REPORT_EVERY_S), so both stay counted, unreported
    assert_eq!(r.count.load(Ordering::Relaxed), 2);
    assert_eq!(r.waited_us.load(Ordering::Relaxed), 750);
}

// tikv-client keeps its proto module private, so the nested WriteConflict can only be reached through Default
#[allow(clippy::field_reassign_with_default)]
fn write_conflict(reason: i32) -> tikv_client::Error {
    let mut k = tikv_client::ProtoKeyError::default();
    k.conflict = Some(Default::default());
    k.conflict.as_mut().unwrap().reason = reason;
    tikv_client::Error::KeyError(Box::new(k))
}

#[test]
fn only_a_pessimistic_retry_conflict_is_taken_again_in_place() {
    use tikv_client::Error as E;
    let wrap = |inner: E| E::PessimisticLockError {
        inner: Box::new(inner),
        success_keys: Vec::new(),
    };
    // the lock lost to a write committed after its for_update_ts: lock again with a fresh one
    let retry = wrap(write_conflict(REASON_PESSIMISTIC_RETRY));
    assert!(pessimistic_retry(&retry));
    assert_eq!(conflict_kind(&retry), "write-conflict:pessimistic-retry");
    assert!(pessimistic_retry(&E::MultipleKeyErrors(vec![
        write_conflict(REASON_PESSIMISTIC_RETRY),
        write_conflict(REASON_PESSIMISTIC_RETRY),
    ])));
    // every other conflict, a deadlock, a lock and a non-key error stay MD_CONFLICT for the caller's whole-txn retry
    assert!(!pessimistic_retry(&wrap(write_conflict(0))));
    assert!(!pessimistic_retry(&E::MultipleKeyErrors(vec![
        write_conflict(REASON_PESSIMISTIC_RETRY),
        write_conflict(0),
    ])));
    assert!(!pessimistic_retry(&E::MultipleKeyErrors(Vec::new())));
    let dl = wrap(E::KeyError(Box::new(tikv_client::ProtoKeyError {
        deadlock: Some(Default::default()),
        ..Default::default()
    })));
    assert!(!pessimistic_retry(&dl));
    assert_eq!(conflict_kind(&dl), "deadlock");
    assert!(!pessimistic_retry(&E::KeyError(Box::default())));
    assert!(!pessimistic_retry(&E::StringError("x".into())));
    assert_eq!(code(&map_client_error(&retry, None)), md::MD_CONFLICT);
}

/// XO order of 11 Nov 2026: the MD_CONFLICT line names the conflicting key's record family and its primary's (never
/// the key), through every error shape a conflict arrives in; an answer with no write conflict names none, and a key
/// that does not decode is -1.
#[test]
fn a_write_conflict_names_the_family_of_its_key_and_primary() {
    use nv_stx_metadata::key::KeyBuf;
    use tikv_client::Error as E;
    let key = |family: u8| {
        let mut k = KeyBuf::namespace(&[0x11; 16], &[0x22; 16], family).unwrap();
        k.id(&[0x42; 16]).unwrap();
        k.finish().unwrap()
    };
    #[allow(clippy::field_reassign_with_default)]
    let conflict_on = |k: Vec<u8>, p: Vec<u8>, reason: i32| {
        let mut e = tikv_client::ProtoKeyError::default();
        e.conflict = Some(Default::default());
        let c = e.conflict.as_mut().unwrap();
        c.key = k;
        c.primary = p;
        c.reason = reason;
        E::KeyError(Box::new(e))
    };
    let bare = conflict_on(key(0x03), key(0x05), 0);
    assert_eq!(conflict_families(&bare), Some((0x03, 0x05, 0)));
    let wrapped = E::PessimisticLockError {
        inner: Box::new(conflict_on(key(0x07), key(0x07), REASON_PESSIMISTIC_RETRY)),
        success_keys: Vec::new(),
    };
    assert_eq!(
        conflict_families(&wrapped),
        Some((0x07, 0x07, REASON_PESSIMISTIC_RETRY))
    );
    let many = E::MultipleKeyErrors(vec![
        E::KeyError(Box::default()),
        conflict_on(vec![0xFF], key(0x03), 0),
    ]);
    assert_eq!(conflict_families(&many), Some((-1, 0x03, 0)));
    assert_eq!(conflict_families(&E::KeyError(Box::default())), None);
    assert_eq!(conflict_families(&E::StringError("x".into())), None);
    assert_eq!(code(&map_client_error(&bare, None)), md::MD_CONFLICT);
    // the lock-wait observer is registered by the authority's constructor and takes families only
    assert_eq!(key_family(&key(0xC2)), 0xC2);
    observe_lock_wait(&[(key(0x03), key(0x05))], Duration::from_millis(3), true);
}

/// The answers the old log folded into "other-key-error" are named (the #1503 crash replay's MD_CONFLICT), and the
/// locks behind one are found for the facts line; every one stays MD_CONFLICT.
#[test]
fn a_live_lock_and_the_other_key_errors_are_named_in_the_conflict_log() {
    use tikv_client::Error as E;
    let lock = tikv_client::ProtoLockInfo {
        lock_ttl: 3000,
        ..Default::default()
    };
    let live = E::ResolveLockError(vec![lock.clone()]);
    assert_eq!(conflict_kind(&live), "resolve-lock:live");
    assert_eq!(answer_locks(&live).len(), 1);
    assert_eq!(code(&map_client_error(&live, None)), md::MD_CONFLICT);
    let locked = E::KeyError(Box::new(tikv_client::ProtoKeyError {
        locked: Some(lock),
        ..Default::default()
    }));
    assert_eq!(conflict_kind(&locked), "locked");
    assert_eq!(
        answer_locks(&locked).first().map(|l| l.lock_ttl),
        Some(3000)
    );
    let nf = E::KeyError(Box::new(tikv_client::ProtoKeyError {
        txn_not_found: Some(Default::default()),
        ..Default::default()
    }));
    assert_eq!(conflict_kind(&nf), "txn-not-found");
    let rt = E::KeyError(Box::new(tikv_client::ProtoKeyError {
        retryable: "x".into(),
        ..Default::default()
    }));
    assert_eq!(conflict_kind(&rt), "retryable");
    assert_eq!(
        conflict_kind(&E::KeyError(Box::default())),
        "other-key-error"
    );
}

/// The unavailable answer's logged cause names the client error and the region error's field from a fixed vocabulary,
/// never the error's text (which can carry key bytes, INV-MD-41).
#[test]
fn an_unavailable_cause_is_named_from_a_closed_vocabulary() {
    use tikv_client::Error as E;
    let busy = tikv_client::ProtoRegionError {
        server_is_busy: Some(Default::default()),
        message: "key 'tenant-object-name' busy".into(),
        ..Default::default()
    };
    assert_eq!(
        client_error_cause(&E::RegionError(Box::new(busy))),
        ("RegionError", "server_is_busy")
    );
    let not_leader = tikv_client::ProtoRegionError {
        not_leader: Some(Default::default()),
        ..Default::default()
    };
    assert_eq!(
        client_error_cause(&E::RegionError(Box::new(not_leader))),
        ("RegionError", "not_leader")
    );
    assert_eq!(
        client_error_cause(&E::RegionError(Box::default())),
        ("RegionError", "unnamed")
    );
    assert_eq!(
        client_error_cause(&E::NoCurrentRegions),
        ("NoCurrentRegions", "")
    );
    let (cause, detail) = client_error_cause(&E::StringError("secret-key-bytes".into()));
    assert_eq!((cause, detail), ("Other", ""));
}

/// F (operator ruling q40): the pinned client's plaintext dial gate (vendor patch 0002) refuses a remote address, and
/// the logged cause keeps that reason as a fixed name, never the address. The error comes from the real client.
#[test]
fn a_refused_plaintext_dial_is_named_in_the_unavailable_cause() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let e = rt
        .block_on(tikv_client::SecurityManager::default().connect("10.0.0.5:2379", |c| c))
        .expect_err("a remote address without TLS");
    assert_eq!(
        client_error_cause(&e),
        ("InternalError", "plaintext-non-loopback")
    );
    // the loopback address passes the gate (no refusal); the dial itself then fails or succeeds on its own
    let near = rt.block_on(tikv_client::SecurityManager::default().connect("127.0.0.1:9", |c| c));
    if let Err(e) = near {
        assert_ne!(client_error_cause(&e).1, "plaintext-non-loopback");
    }
}

fn scope(tenant: u8, namespace: u8) -> MetadataScope {
    MetadataScope::for_test(TestScopeParts {
        tenant: TenantId::from_bytes([tenant; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([namespace; 16]).unwrap(),
        principal: PrincipalContext {
            principal: PrincipalId::from_bytes([6; 16]).unwrap(),
            kind: PrincipalKind::LocalUser,
            home: PrincipalHome::Tenant(TenantId::from_bytes([tenant; 16]).unwrap()),
            credential: CredentialRef {
                id: CredentialId::from_bytes([7; 16]).unwrap(),
                generation: CredentialGeneration::new(1).unwrap(),
            },
            authority: AuthorityScope::Cluster(ClusterId::from_bytes([18; 16]).unwrap()),
        },
        policy_generation: PolicyGeneration::new(4).unwrap(),
        namespace_epoch: NamespaceEpoch::new(2).unwrap(),
        deadline: Deadline::after(Instant::now(), Duration::from_secs(5)),
        bucket_admin: None,
    })
}

/// A valid head body (a delete marker, so no manifest root) at `head_revision`.
fn marker_head(head_revision: u64) -> ObjectHead {
    ObjectHead {
        current: generation(9).as_bytes().to_vec(),
        current_kind: EntryKind::DeleteMarker as i32,
        last_version_seq: 2,
        summary: Some(nv_stx_metadata::records::publication::HeadSummary {
            logical_length: 0,
            etag: vec![],
            last_modified_ns: 2,
            storage_class: 0,
            tso_ordered: false,
        }),
        head_revision,
        last_commit_id: vec![0x52; 16],
        ..Default::default()
    }
}

/// The value CP-019 stores for `head` under `key`, stamped with `owner`'s scope at `revision` (`queue` + `apply`).
fn stored(owner: &MetadataScope, key: &[u8], head: &ObjectHead, revision: u64) -> Vec<u8> {
    let mut header = header_of::<ObjectHead>(owner).unwrap();
    header.record_revision = revision;
    let mut body = Vec::new();
    head.encode_body(&mut body).unwrap();
    let (kh, _) = validate_key(key).unwrap();
    encode_value(&kh, &header, &body).unwrap()
}

fn head_key(s: &MetadataScope) -> Vec<u8> {
    ObjectHeadKey {
        bucket: BucketId::from_bytes([0x30; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(b"same/key").unwrap(),
    }
    .encode(s)
    .unwrap()
}

#[test]
fn namespace_isolation_both_halves() {
    let a = scope(1, 2);
    let b = scope(1, 3); // same tenant, other namespace
    let c = scope(4, 2); // other tenant, same namespace byte
    let (ka, kb, kc) = (head_key(&a), head_key(&b), head_key(&c));
    // PRESERVE: a head written under A reads back under A with its fields intact
    let bytes = stored(&a, &ka, &marker_head(1), 1);
    let got = decode::<ObjectHead>(&a, &ka, &bytes).unwrap();
    assert_eq!(got.revision, 1);
    assert_eq!(got.record, marker_head(1));
    // DENY: the same bucket and object key under B or C is another key, so no collision and no discovery
    assert_ne!(ka, kb);
    assert_ne!(ka, kc);
    assert_ne!(kb, kc);
    for (other, ko) in [(&b, &kb), (&c, &kc)] {
        // DENY (read): B's (or C's) stored value, found under A's key, is refused before any field is used
        let foreign = stored(other, ko, &marker_head(1), 1);
        assert_eq!(
            code(&decode::<ObjectHead>(&a, &ka, &foreign).unwrap_err()),
            md::MD_OWNERSHIP_MISMATCH
        );
        // DENY (write): a value stamped with B's owner cannot even be encoded under A's key
        let mut header = header_of::<ObjectHead>(other).unwrap();
        header.record_revision = 1;
        let (kh, _) = validate_key(&ka).unwrap();
        assert!(encode_value(&kh, &header, &[]).is_err());
        // PRESERVE: under its own key it reads back for its owner
        assert_eq!(
            decode::<ObjectHead>(other, ko, &foreign).unwrap().revision,
            1
        );
    }
    // DENY: a record of another family under the key is malformed, never read as a head
    let version = decode::<ObjectVersion>(&a, &ka, &bytes).unwrap_err();
    assert_eq!(code(&version), md::MD_VALUE_MALFORMED);
}

/// §3.7 `scan`'s owner-check path (tenancy, the pilot review's MED-2): a row stamped for B (or another tenant's C)
/// planted inside A's scanned range fails A's whole scan closed with `MD_OWNERSHIP_MISMATCH` and is never returned
/// (DENY); the same range holding only A's own rows answers them (ALLOW), and a key outside A's header is refused.
#[test]
fn scan_rows_fail_closed_on_a_foreign_stamped_row() {
    let (a, b, c) = (scope(1, 2), scope(1, 3), scope(4, 2));
    let at = |s: &MetadataScope, k: &[u8]| {
        ObjectHeadKey {
            bucket: BucketId::from_bytes([0x30; 16]).unwrap(),
            key: ObjectKey::from_wire_bytes(k).unwrap(),
        }
        .encode(s)
        .unwrap()
    };
    let (k1, k2, k3) = (at(&a, b"s/1"), at(&a, b"s/2"), at(&a, b"s/3"));
    let own = |k: &[u8]| (k.to_vec(), stored(&a, k, &marker_head(1), 1));
    // ALLOW: A's own rows come back in order, keys parsed
    let got = scan_rows::<ObjectHead>(&a, vec![own(&k1), own(&k2), own(&k3)]).unwrap();
    let keys: Vec<Vec<u8>> = got.iter().map(|(k, _)| k.key.as_bytes().to_vec()).collect();
    assert_eq!(
        keys,
        vec![b"s/1".to_vec(), b"s/2".to_vec(), b"s/3".to_vec()]
    );
    for other in [&b, &c] {
        // DENY: the middle row holds the bytes another namespace's writer produced (stamped for it), at A's key
        let foreign = stored(other, &at(other, b"s/2"), &marker_head(1), 1);
        let r = scan_rows::<ObjectHead>(&a, vec![own(&k1), (k2.clone(), foreign), own(&k3)]);
        assert_eq!(code(&r.unwrap_err()), md::MD_OWNERSHIP_MISMATCH);
    }
    // DENY: a row under B's own key (outside A's header) is refused too, never parsed as A's
    let kb = at(&b, b"s/2");
    let r = scan_rows::<ObjectHead>(&a, vec![(kb.clone(), stored(&b, &kb, &marker_head(1), 1))]);
    assert!(r.is_err());
}

#[test]
fn head_revision_rule_r8_both_halves() {
    let a = scope(1, 2);
    let ka = head_key(&a);
    let mut body = Vec::new();
    marker_head(3).encode_body(&mut body).unwrap();
    // PRESERVE: the write check passes when the body carries the revision the commit assigns, and the read decodes it
    check_header_rules(FAMILY_OBJECT_HEAD, 3, &body).unwrap();
    assert_eq!(
        decode::<ObjectHead>(&a, &ka, &stored(&a, &ka, &marker_head(3), 3))
            .unwrap()
            .revision,
        3
    );
    // DENY: a head whose head_revision differs from the assigned revision is refused on write and on read
    assert_eq!(
        code(&check_header_rules(FAMILY_OBJECT_HEAD, 4, &body).unwrap_err()),
        md::MD_VALUE_MALFORMED
    );
    assert_eq!(
        code(&decode::<ObjectHead>(&a, &ka, &stored(&a, &ka, &marker_head(3), 4)).unwrap_err()),
        md::MD_VALUE_MALFORMED
    );
    // PRESERVE: other families carry no R8 coupling
    check_header_rules(FAMILY_OBJECT_HEAD + 1, 4, &body).unwrap();
}

fn directory_entry(record: u8) -> RecordDirectoryEntry {
    RecordDirectoryEntry {
        record_id: vec![record; 16],
        security_domain: vec![0x53; 16],
        representation: Some(RecordRepresentation {
            compression: Some(ReprTag {
                code: 0x0101,
                version: 1,
            }),
            encryption: Some(ReprTag {
                code: 0x0201,
                version: 1,
            }),
            chunking: Some(ReprTag {
                code: 0x0301,
                version: 1,
            }),
            representation_version: 1,
            checksum_code: 1,
        }),
        logical_length: 5,
        stored_length: 4096,
        placements: vec![Placement {
            node_id: vec![0x4E; 16],
            pool_id: vec![0x50; 16],
            locator: vec![0xAA; 80],
            placement_generation: 1,
            allocation_generation: 1,
            flush_profile: 1,
            qualification: 2,
            writer_epoch: 1,
        }],
        protection_state: ProtectionState::Protected as i32,
        live_generation: 1,
        ..Default::default()
    }
}

/// B5-18 M1 (SEAM-03 co-owner nv-stx's condition 1, 17 November 2026): the namespace audit sealer's reads check
/// ownership in the VALUE as well as the key, at this crate's decode site (`decode` → `decode_record` → `decode_value`,
/// which `outbox_scan` (the T1 rows of `outbox_after`), `last_audit_batch` (0x90) and every point read (the 0x72
/// cursor) call on each row before it is released). DENY: a row stamped for another namespace of the same tenant, or
/// for another tenant, placed under the sealer's own key prefix (a T1 OutboxEvent 0x70, a T1 AuditBatch 0x90, the
/// audit-sealer cursor 0x72) is refused `MD_OWNERSHIP_MISMATCH`, never skipped (a refused row fails the whole read,
/// since each read returns on the first refusal). ALLOW: the sealer's own rows decode. The scope is the real
/// `NamespaceAuditSeal` one, paired with `OP_AUDIT_SEAL`.
#[test]
fn b518_the_audit_sealers_reads_refuse_a_foreign_stamped_row_under_its_own_prefix() {
    use nv_stx_metadata::authority::{
        AuditBatchKey, OP_AUDIT_SEAL, OutboxConsumerKey, OutboxEventKey, ScopePurpose,
    };
    use nv_stx_metadata::records::outbox::OutboxConsumer;
    let sealer = |t: u8, n: u8| {
        MetadataScope::for_test_paired(
            ScopePurpose::NamespaceAuditSeal,
            Some(OP_AUDIT_SEAL),
            TenantId::from_bytes([t; 16]).unwrap(),
            NamespaceId::from_bytes([n; 16]).unwrap(),
            CommitId::from_bytes([0xC5; 16]).unwrap(),
            Deadline::after(Instant::now(), Duration::from_secs(5)),
        )
    };
    let id = nv_stx_types::id::OutboxEventId::from_bytes([0x0E; 16]).unwrap();
    let ev_key = |s: &MetadataScope| {
        OutboxEventKey {
            partition: 3,
            commit_order: 7,
            event: id,
        }
        .encode(s)
        .unwrap()
    };
    let batch_key = |s: &MetadataScope| {
        AuditBatchKey {
            stream_kind: 1,
            partition: 3,
            batch_seq: 1,
        }
        .encode(s)
        .unwrap()
    };
    let cursor_key = |s: &MetadataScope| {
        OutboxConsumerKey {
            consumer_id: "audit-sealer".into(),
            partition: 3,
        }
        .encode(s)
        .unwrap()
    };
    let event = OutboxEvent {
        id: id.as_bytes().to_vec(),
        r#type: nv_stx_metadata::records::outbox::event_type(
            nv_stx_metadata::outbox::EventClass::AuditRequired,
        ),
        time_ns: 1,
        partition: 3,
        commit_order: 7,
        policy_generation: 1,
        data: vec![0x5A; 40],
        ..Default::default()
    };
    let batch = AuditBatchBody::new(vec![0x0A; 32]).unwrap();
    let cursor = OutboxConsumer {
        consumer_id: "audit-sealer".into(),
        mandatory: true,
        class_filter: vec!["audit.required".into()],
        max_evidence_version: 0,
        acked_order: 6,
        consumer_fence: 1,
        updated_ns: 1,
        bytes_acked: None,
    };
    let own = sealer(1, 2);
    let (ke, kb, kc) = (ev_key(&own), batch_key(&own), cursor_key(&own));
    // ALLOW: the sealer's own rows decode under its own keys
    assert_eq!(
        decode::<OutboxEvent>(&own, &ke, &stored_record(&own, &ke, &event, 0))
            .unwrap()
            .record,
        event
    );
    decode::<AuditBatchBody>(&own, &kb, &stored_record(&own, &kb, &batch, 0)).unwrap();
    decode::<OutboxConsumer>(&own, &kc, &stored_record(&own, &kc, &cursor, 0)).unwrap();
    // DENY: namespace 3 of the same tenant, and tenant 4's namespace 2 (the same namespace byte): each row as that
    // owner's writer produced it, placed at the sealer's own key
    for other in [sealer(1, 3), sealer(4, 2)] {
        let what = format!("{:?}", other.namespace_id());
        let foreign = stored_record(&other, &ev_key(&other), &event, 0);
        assert_eq!(
            code(&decode::<OutboxEvent>(&own, &ke, &foreign).unwrap_err()),
            md::MD_OWNERSHIP_MISMATCH,
            "0x70 {what}"
        );
        let foreign = stored_record(&other, &batch_key(&other), &batch, 0);
        assert_eq!(
            code(&decode::<AuditBatchBody>(&own, &kb, &foreign).unwrap_err()),
            md::MD_OWNERSHIP_MISMATCH,
            "0x90 {what}"
        );
        let foreign = stored_record(&other, &cursor_key(&other), &cursor, 0);
        assert_eq!(
            code(&decode::<OutboxConsumer>(&own, &kc, &foreign).unwrap_err()),
            md::MD_OWNERSHIP_MISMATCH,
            "0x72 {what}"
        );
    }
}

/// The value bytes of `body` (an `R`) stored under `key` for `owner`, with header `flags`.
fn stored_record<R: Record>(owner: &MetadataScope, key: &[u8], body: &R, flags: u16) -> Vec<u8> {
    let mut header = header_of::<R>(owner).unwrap();
    header.record_revision = 1;
    header.flags = flags;
    let mut b = Vec::new();
    body.encode_body(&mut b).unwrap();
    let (kh, _) = validate_key(key).unwrap();
    encode_value(&kh, &header, &b).unwrap()
}

#[test]
fn r9_directory_entry_lives_only_under_its_own_record_id() {
    let a = scope(1, 2);
    let rec = |b: u8| RecordId::from_bytes([b; 16]).unwrap();
    // D37 K2: the entry is grouped under its object; R9 binds it to its record_id within any group
    let dir = |b: u8| RecordDirectoryKey {
        bucket: BucketId::from_bytes([0x42; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(b"k").unwrap(),
        record: rec(b),
    };
    let k1 = dir(0x61).encode(&a).unwrap();
    let k2 = dir(0x62).encode(&a).unwrap();
    let e1 = directory_entry(0x61);
    // PRESERVE: an entry under its own record_id reads back intact, and the write check passes
    let got = decode::<RecordDirectoryEntry>(&a, &k1, &stored_record(&a, &k1, &e1, 0)).unwrap();
    assert_eq!(got.record, e1);
    check_self_key(&a, &e1, &k1).unwrap();
    // DENY: the same entry under another record's key is refused on write and on read (R9)
    assert_eq!(
        code(&check_self_key(&a, &e1, &k2).unwrap_err()),
        md::MD_VALUE_MALFORMED
    );
    assert_eq!(
        code(
            &decode::<RecordDirectoryEntry>(&a, &k2, &stored_record(&a, &k2, &e1, 0)).unwrap_err()
        ),
        md::MD_VALUE_MALFORMED
    );
}

/// The `expect: ok` key bytes of a `schemas/records/md/fixtures/family-keys/v1` fixture (laid by md.py, an independent
/// reference for the §3.4 key layout).
fn family_key_fixture(name: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/records/md/fixtures/family-keys/v1")
        .join(name);
    let text = std::fs::read_to_string(path).unwrap();
    text.lines()
        .filter(|l| !l.starts_with('#'))
        .flat_map(|l| l.split_whitespace())
        .map(|t| u8::from_str_radix(t, 16).unwrap())
        .collect()
}

#[test]
fn ct_md_01_b4_typed_keys_match_the_family_key_fixtures() {
    // the fixtures' tuple: tenant 0x11.., namespace 0x22.., id 0x5A.., page 3. D37 K2 groups ManifestPage and
    // RecordDirectory under their object, so the oracle is md.py's ObjectGroup fixture (bucket 0x5A.., key "a/b\0c",
    // then ObjectVersion 0x11 ‖ generation): its group prefix, then the K2 family and its tuple without bucket and key
    let group = family_key_fixture("namespace-e7-ObjectGroup.hex");
    let prefix = &group[..group.len() - 17];
    assert_eq!(
        group[group.len() - 17],
        0x11,
        "the fixture's logical family"
    );
    let (bucket, key) = (
        BucketId::from_bytes([0x5A; 16]).unwrap(),
        ObjectKey::from_wire_bytes(b"a/b\x00c").unwrap(),
    );
    let s = scope(0x11, 0x22);
    let page = ManifestPageKey {
        bucket,
        key: key.clone(),
        manifest: ManifestId::from_bytes([0x5A; 16]).unwrap(),
        page: 3,
    };
    let mut want = prefix.to_vec();
    want.push(0x20);
    want.extend_from_slice(&[0x5A; 16]);
    want.extend_from_slice(&3u32.to_be_bytes());
    assert_eq!(page.encode(&s).unwrap(), want);
    let dir = RecordDirectoryKey {
        bucket,
        key,
        record: RecordId::from_bytes([0x5A; 16]).unwrap(),
    };
    let mut want = prefix.to_vec();
    want.push(0x22);
    want.extend_from_slice(&[0x5A; 16]);
    assert_eq!(dir.encode(&s).unwrap(), want);
    // the RecordOwner intent key is plain: md.py's family fixture
    let owner = RecordOwnerKey {
        record: RecordId::from_bytes([0x5A; 16]).unwrap(),
    };
    assert_eq!(
        owner.encode(&s).unwrap(),
        family_key_fixture("namespace-2b-RecordOwner.hex")
    );
}

#[test]
fn r12_inline_pages_only_both_halves() {
    let a = scope(1, 2);
    let key = ManifestPageKey {
        bucket: BucketId::from_bytes([0x42; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(b"k").unwrap(),
        manifest: ManifestId::from_bytes([0x4D; 16]).unwrap(),
        page: 0,
    }
    .encode(&a)
    .unwrap();
    let page = ManifestPageBody::new(b"NVSTXMPG page bytes, verbatim".to_vec()).unwrap();
    // PRESERVE: an inline page (flags 0) reads back byte for byte
    let got = decode::<ManifestPageBody>(&a, &key, &stored_record(&a, &key, &page, 0)).unwrap();
    assert_eq!(got.record.as_bytes(), page.as_bytes());
    // the writer's header never carries the external flag
    assert_eq!(header_of::<ManifestPageBody>(&a).unwrap().flags, 0);
    // DENY: an external_page value (flags bit 2) is ERR_FEATURE_DISABLED, never read as page bytes
    let external = stored_record(&a, &key, &page, FLAG_EXTERNAL_BODY);
    assert_eq!(
        code(&decode::<ManifestPageBody>(&a, &key, &external).unwrap_err()),
        err::ERR_FEATURE_DISABLED
    );
}

/// SEAM-03 0.16 §3.6.1 (owner ruling C2): CT for the BucketContext coupling. A write set that changes a bucket's
/// `0xC2` (or `0xC1`) record without its BucketRecord `0x03` is refused before anything is applied; with the `0x03`
/// rewrite of the same bucket in the same namespace it passes.
#[test]
fn bucket_context_inputs_never_change_without_the_bucket_record() {
    use nv_stx_metadata::key::KeyBuf;
    let key = |ns: u8, family: u8, bucket: u8, tail: Option<u64>| {
        let mut k = KeyBuf::namespace(&[0x11; 16], &[ns; 16], family).unwrap();
        k.id(&[bucket; 16]).unwrap();
        if let Some(g) = tail {
            k.inv_u64(g);
        }
        k.finish().unwrap()
    };
    let transform = key(0x22, 0xC2, 0x42, Some(3));
    let encryption = key(0x22, 0xC1, 0x42, None);
    let record = key(0x22, 0x03, 0x42, None);
    // key-only writes (deletes): the 0xC1/0xC2 rule counts any 0x03 mutation
    let check = |keys: &[&Vec<u8>]| {
        check_bucket_context_coupling(keys.iter().map(|k| CoupledWrite {
            key: k.as_slice(),
            put: None,
        }))
    };
    // DENY: 0xC2 changed, 0x03 not rewritten (the stale-context write the read could not see)
    assert_eq!(
        code(&check(&[&transform]).unwrap_err()),
        md::MD_VALUE_MALFORMED
    );
    assert_eq!(
        code(&check(&[&encryption]).unwrap_err()),
        md::MD_VALUE_MALFORMED
    );
    // DENY: the 0x03 of another bucket, or of the same bucket ID in another namespace, does not count
    assert!(check(&[&transform, &key(0x22, 0x03, 0x43, None)]).is_err());
    assert!(check(&[&transform, &key(0x23, 0x03, 0x42, None)]).is_err());
    // PRESERVE: with the record rewritten in the same write set (either order), and a record alone
    check(&[&transform, &record]).unwrap();
    check(&[&record, &encryption, &transform]).unwrap();
    check(&[&record]).unwrap();
    // PRESERVE: unrelated families, including a publication's, are untouched by the rule
    let head = key(0x22, 0x10, 0x42, None);
    check(&[&head]).unwrap();
    check(&[]).unwrap();
}

/// SEAM-03 0.18 §3.6.1 (lane nv-stx's #522 advisories 1 and 4): the catalog entry `0x02` is coupled to its
/// BucketRecord `0x03` (a put needs the named bucket's `0x03` put, Active; a delete needs a `0x03` put in the namespace).
#[test]
fn a_bucket_catalog_entry_never_changes_without_its_record() {
    use nv_stx_metadata::key::KeyBuf;
    use nv_stx_metadata::records::policy_state::{
        BucketNameEntry, BucketRecord, BucketState, POLICY_STATE_SCHEMA_VERSION, Versioning,
    };
    use nv_stx_metadata::records::publication::encode_body;
    let rec_key = |ns: u8, bucket: u8| {
        let mut k = KeyBuf::namespace(&[0x11; 16], &[ns; 16], 0x03).unwrap();
        k.id(&[bucket; 16]).unwrap();
        k.finish().unwrap()
    };
    let name_key = |ns: u8, name: &[u8]| {
        let mut k = KeyBuf::namespace(&[0x11; 16], &[ns; 16], 0x02).unwrap();
        k.esc(name);
        k.finish().unwrap()
    };
    let entry = |bucket: u8| {
        encode_body(&BucketNameEntry {
            bucket_id: vec![bucket; 16],
            owner_principal: vec![0x50; 16],
            generation: 5,
            encryption_profile: vec![0x0E; 16],
        })
        .unwrap()
    };
    let record = |bucket: u8, state: BucketState| {
        let ctx = nv_stx_types::BucketContext {
            bucket: nv_stx_types::id::BucketId::from_bytes([bucket; 16]).unwrap(),
            bucket_generation: nv_stx_types::generation::BucketGeneration::new(5).unwrap(),
            pipeline_generation: nv_stx_types::generation::PipelineGeneration::new(2).unwrap(),
            deduplication: nv_stx_types::profile::Selection::None,
            compression: nv_stx_types::profile::Selection::None,
            encryption: nv_stx_types::BucketEncryptionSummary {
                id: nv_stx_types::id::BucketEncryptionProfileId::from_bytes([0x0E; 16]).unwrap(),
                mode: nv_stx_types::EncryptionSummary::None,
                security_domain: nv_stx_types::id::SecurityDomainId::from_bytes([0x0C; 16])
                    .unwrap(),
            },
        };
        encode_body(&BucketRecord {
            bucket_id: vec![bucket; 16],
            name: b"photos".to_vec(),
            owner_principal: vec![0x50; 16],
            created_at_ns: 1,
            versioning: Versioning::Enabled as i32,
            encryption_profile: vec![0x0E; 16],
            pipeline_generation: 2,
            bucket_policy_generation: 1,
            state: state as i32,
            context: nv_stx_types::canon::Cbe::to_cbe_vec(&ctx),
            provider_attachment: Vec::new(),
            folders_ever: false,
            require_whole_sha256: false,
        })
        .unwrap()
    };
    let v = POLICY_STATE_SCHEMA_VERSION;
    let (nk, nk_other_ns) = (name_key(0x22, b"photos"), name_key(0x23, b"photos"));
    let (rk, rk_other) = (rec_key(0x22, 0x42), rec_key(0x22, 0x43));
    let (e42, e43) = (entry(0x42), entry(0x43));
    let (active, deleting) = (
        record(0x42, BucketState::Active),
        record(0x42, BucketState::Deleting),
    );
    let active43 = record(0x43, BucketState::Active);
    let put = |k: &[u8], b: &[u8]| (k.to_vec(), Some(b.to_vec()));
    let del = |k: &[u8]| (k.to_vec(), None::<Vec<u8>>);
    let check = |ws: &[(Vec<u8>, Option<Vec<u8>>)]| {
        check_bucket_context_coupling(ws.iter().map(|(k, b)| CoupledWrite {
            key: k,
            put: b.as_deref().map(|b| (v, b)),
        }))
    };
    // PRESERVE: CreateBucket writes the entry and the Active record (either order)
    check(&[put(&nk, &e42), put(&rk, &active)]).unwrap();
    check(&[put(&rk, &active), put(&nk, &e42)]).unwrap();
    // PRESERVE: the Active -> Deleting commit releases the name and rewrites the record
    check(&[del(&nk), put(&rk, &deleting)]).unwrap();
    // PRESERVE: a record rewrite alone (a later Deleting progress write) is untouched
    check(&[put(&rk, &deleting)]).unwrap();
    // DENY: an entry alone (advisory 1: a generation or owner change the record never followed)
    let e = check(&[put(&nk, &e42)]).unwrap_err();
    assert_eq!(code(&e), md::MD_VALUE_MALFORMED);
    // DENY: an entry with the record of another bucket, or of the same bucket ID in another namespace
    assert!(check(&[put(&nk, &e42), put(&rk_other, &active43)]).is_err());
    assert!(check(&[put(&nk_other_ns, &e42), put(&rk, &active)]).is_err());
    // DENY: a record delete is not a record write for the entry
    assert!(check(&[put(&nk, &e42), del(&rk)]).is_err());
    // DENY: an entry naming a bucket whose record leaves Active (advisory 4)
    let e = check(&[put(&nk, &e42), put(&rk, &deleting)]).unwrap_err();
    assert_eq!(code(&e), md::MD_VALUE_MALFORMED);
    // DENY: a name released with no record write in its namespace
    assert!(check(&[del(&nk)]).is_err());
    assert!(check(&[del(&nk_other_ns), put(&rk, &deleting)]).is_err());
    // PRESERVE pair of the other-bucket DENY: the entry naming 0x43 with 0x43's record
    check(&[put(&nk, &e43), put(&rk_other, &active43)]).unwrap();
    // DENY: a body that does not decode
    assert!(check(&[put(&nk, b"\xff\xff"), put(&rk, &active)]).is_err());
    // Only each key's LAST mutation counts: the commit applies the buffer in order (lane nv-stx's A1 on #555).
    // DENY: 0x03 put Active then put Deleting, with a 0x02 put (the committed record is not Active)
    let e = check(&[put(&nk, &e42), put(&rk, &active), put(&rk, &deleting)]).unwrap_err();
    assert_eq!(code(&e), md::MD_VALUE_MALFORMED);
    // DENY: 0x03 put Active then deleted, with a 0x02 put (no record is committed)
    assert!(check(&[put(&nk, &e42), put(&rk, &active), del(&rk)]).is_err());
    // DENY: 0x02 deleted then put again naming a bucket whose record leaves Active
    assert!(check(&[del(&nk), put(&nk, &e42), put(&rk, &deleting)]).is_err());
    // PRESERVE pair: 0x03 put Deleting then put Active, with the 0x02 put, commits an Active record
    check(&[put(&nk, &e42), put(&rk, &deleting), put(&rk, &active)]).unwrap();
    // PRESERVE pair: a 0x02 put then delete is a released name; with the record's write it passes
    check(&[put(&nk, &e42), del(&nk), put(&rk, &deleting)]).unwrap();
    // DENY: a released name whose only record mutation is a delete (no record write is committed)
    assert!(check(&[del(&nk), put(&rk, &deleting), del(&rk)]).is_err());
}

/// An S3Credential `0x08` body (SEAM-03 0.21 §3.6.11 R17) for `credential` under `akid`.
fn credential_body(
    credential: u8,
    akid: &[u8],
) -> nv_stx_metadata::records::credential::S3CredentialBody {
    use nv_stx_metadata::records::credential::{
        CredentialKind, CredentialState, S3CredentialBody, SealedSecret,
    };
    S3CredentialBody {
        credential_id: vec![credential; 16],
        access_key_id: akid.to_vec(),
        principal_id: vec![0x50; 16],
        kind: CredentialKind::Permanent as i32,
        restriction: None,
        sealed_secret: Some(SealedSecret {
            key_id: 3,
            nonce: vec![0xA1; 12],
            ciphertext: vec![0xA2; 30],
            tag: vec![0xA3; 16],
        }),
        state: CredentialState::Active as i32,
        credential_generation: 1,
        created_at_ms: 1_793_000_000_000,
        expires_at_ms: None,
    }
}

const AKID_A: &[u8] = b"NXAB2345CDEFGH67IJKL";
const AKID_B: &[u8] = b"NXZZ2345CDEFGH67IJKL";

/// SEAM-03 0.21 §3.6.11 R17: an S3Credential body lives only under the key its own `access_key_id` forms, checked on
/// write (`check_self_key`), on a scoped read (`decode`) and on the scope-free read the LB adapter uses
/// (`decode_record`).
#[test]
fn r17_credential_body_lives_only_under_its_own_access_key_id() {
    use nv_stx_metadata::authority::S3CredentialKey;
    use nv_stx_metadata::records::credential::S3CredentialBody;
    let a = scope(1, 2);
    let ka = S3CredentialKey {
        access_key_id: AKID_A.to_vec(),
    }
    .encode(&a)
    .unwrap();
    let kb = S3CredentialKey {
        access_key_id: AKID_B.to_vec(),
    }
    .encode(&a)
    .unwrap();
    let body = credential_body(0x43, AKID_A);
    // PRESERVE: under its own key it is written and read back intact by both read paths
    check_self_key(&a, &body, &ka).unwrap();
    let stored = stored_record(&a, &ka, &body, 0);
    assert_eq!(
        decode::<S3CredentialBody>(&a, &ka, &stored).unwrap().record,
        body
    );
    assert_eq!(
        decode_record::<S3CredentialBody>(&ka, &stored)
            .unwrap()
            .record,
        body
    );
    // DENY: the same body under another credential's key is refused on write and on both reads
    assert_eq!(
        code(&check_self_key(&a, &body, &kb).unwrap_err()),
        md::MD_VALUE_MALFORMED
    );
    let moved = stored_record(&a, &kb, &body, 0);
    assert_eq!(
        code(&decode::<S3CredentialBody>(&a, &kb, &moved).unwrap_err()),
        md::MD_VALUE_MALFORMED
    );
    assert_eq!(
        code(&decode_record::<S3CredentialBody>(&kb, &moved).unwrap_err()),
        md::MD_VALUE_MALFORMED
    );
}

/// SEAM-03 0.21 §3.6.11 R18 (lane nv-stx's #522 advisory 2): S3Credential `0x08` and S3CredentialById `0x45` are
/// written together; for each key only the last mutation counts.
#[test]
fn an_s3_credential_never_changes_without_its_by_id_row() {
    use nv_stx_metadata::authority::{S3CredentialByIdKey, S3CredentialKey};
    use nv_stx_metadata::records::policy_state::{POLICY_STATE_SCHEMA_VERSION, S3CredentialById};
    use nv_stx_metadata::records::publication::encode_body;
    let s = scope(1, 0x22);
    let other_ns = scope(1, 0x23);
    let cred_key = |sc: &MetadataScope, akid: &[u8]| {
        S3CredentialKey {
            access_key_id: akid.to_vec(),
        }
        .encode(sc)
        .unwrap()
    };
    let id_key = |sc: &MetadataScope, c: u8| {
        S3CredentialByIdKey {
            credential: CredentialId::from_bytes([c; 16]).unwrap(),
        }
        .encode(sc)
        .unwrap()
    };
    let cred = |c: u8, akid: &[u8]| encode_body(&credential_body(c, akid)).unwrap();
    let index = |akid: &[u8]| {
        encode_body(&S3CredentialById {
            access_key_id: akid.to_vec(),
        })
        .unwrap()
    };
    let (v8, v45) = (
        nv_stx_metadata::records::credential::S3_CREDENTIAL_SCHEMA_VERSION,
        POLICY_STATE_SCHEMA_VERSION,
    );
    let (ka, kb) = (cred_key(&s, AKID_A), cred_key(&s, AKID_B));
    let (i43, i44) = (id_key(&s, 0x43), id_key(&s, 0x44));
    let (ka_other, i43_other) = (cred_key(&other_ns, AKID_A), id_key(&other_ns, 0x43));
    let (c43a, c44b, c44a) = (cred(0x43, AKID_A), cred(0x44, AKID_B), cred(0x44, AKID_A));
    let (xa, xb) = (index(AKID_A), index(AKID_B));
    // (key, Some(body)) is a put, (key, None) a delete; the schema version is the family's
    let put = |k: &[u8], b: &[u8]| (k.to_vec(), Some(b.to_vec()));
    let del = |k: &[u8]| (k.to_vec(), None::<Vec<u8>>);
    let check = |ws: &[(Vec<u8>, Option<Vec<u8>>)]| {
        check_bucket_context_coupling(ws.iter().map(|(k, b)| {
            let (h, _) = read_header(k).unwrap();
            let v = if h.family == 0x08 { v8 } else { v45 };
            CoupledWrite {
                key: k,
                put: b.as_deref().map(|b| (v, b)),
            }
        }))
    };
    let denied = |ws: &[(Vec<u8>, Option<Vec<u8>>)]| {
        assert_eq!(code(&check(ws).unwrap_err()), md::MD_VALUE_MALFORMED);
    };
    // PRESERVE: a coupled put pair (either order)
    check(&[put(&ka, &c43a), put(&i43, &xa)]).unwrap();
    check(&[put(&i43, &xa), put(&ka, &c43a)]).unwrap();
    // PRESERVE: a coupled delete pair
    check(&[del(&ka), del(&i43)]).unwrap();
    // PRESERVE: two independent credentials in one buffer
    check(&[
        put(&ka, &c43a),
        put(&kb, &c44b),
        put(&i44, &xb),
        put(&i43, &xa),
    ])
    .unwrap();
    // DENY: 0x08 alone; 0x45 alone
    denied(&[put(&ka, &c43a)]);
    denied(&[put(&i43, &xa)]);
    // DENY: mismatched credential_id (the 0x45 row of another credential)
    denied(&[put(&ka, &c43a), put(&i44, &xa)]);
    // DENY: mismatched access_key_id (the 0x45 body names another key)
    denied(&[put(&ka, &c43a), put(&i43, &xb)]);
    // DENY: the pair in two namespaces
    denied(&[put(&ka, &c43a), put(&i43_other, &xa)]);
    denied(&[put(&ka_other, &c43a), put(&i43, &xa)]);
    // DENY: a 0x08 put later overridden by a 0x08 delete, with no 0x45 delete
    denied(&[put(&ka, &c43a), put(&i43, &xa), del(&ka)]);
    // DENY: a 0x45 put later overridden by a 0x45 delete, with no 0x08 delete
    denied(&[put(&ka, &c43a), put(&i43, &xa), del(&i43)]);
    // DENY: a delete of one without the other
    denied(&[del(&ka)]);
    denied(&[del(&i43)]);
    denied(&[del(&ka), del(&i43_other)]);
    // DENY: a later 0x08 put names another credential than the 0x45 row (last mutation decides)
    denied(&[put(&ka, &c43a), put(&i43, &xa), put(&ka, &c44a)]);
    // PRESERVE pair: the last put re-couples it (an earlier put of another credential under the key is overridden)
    check(&[put(&ka, &c43a), del(&ka), put(&ka, &c44a), put(&i44, &xa)]).unwrap();
    // DENY: a 0x45 delete pairs only with a 0x08 delete in its namespace; an access key ID moved to a new credential
    // in place (0x08 overwritten, old 0x45 deleted) has none, so it is refused (a delete carries no body to pair by)
    denied(&[put(&ka, &c44a), put(&i44, &xa), del(&i43)]);
    // PRESERVE pair: rotation, the old credential's pair deleted and the new one's written
    check(&[del(&ka), del(&i43), put(&kb, &c44b), put(&i44, &xb)]).unwrap();
    // PRESERVE pair of the override DENY: put then delete of both is a coupled delete
    check(&[put(&ka, &c43a), put(&i43, &xa), del(&ka), del(&i43)]).unwrap();
    // DENY: a body that does not decode, in either family
    denied(&[put(&ka, b"\xff\xff"), put(&i43, &xa)]);
    denied(&[put(&ka, &c43a), put(&i43, b"\xff\xff")]);
}

/// WP-D0-13 task 5 (SEAM-06 §3.9 row 1), both halves: the fence admits only when present, Active and at the epoch;
/// absent, another epoch and every other state are `LK_NAMESPACE_EPOCH_STALE`, never a default.
#[test]
fn the_namespace_fence_admits_only_an_active_record_at_the_epoch() {
    let e1 = NamespaceEpoch::new(1).unwrap();
    // ALLOW
    fence_admits(Some(&NamespaceFence::active(1)), e1).unwrap();
    // DENY
    let stale = lk::LK_NAMESPACE_EPOCH_STALE;
    assert_eq!(code(&fence_admits(None, e1).unwrap_err()), stale);
    assert_eq!(
        code(&fence_admits(Some(&NamespaceFence::active(2)), e1).unwrap_err()),
        stale
    );
    for state in [
        FenceState::Suspended,
        FenceState::Promoting,
        FenceState::Fenced,
        FenceState::Unspecified,
    ] {
        let f = NamespaceFence {
            fence_state: state as i32,
            ..NamespaceFence::active(1)
        };
        assert_eq!(
            code(&fence_admits(Some(&f), e1).unwrap_err()),
            stale,
            "{state:?}"
        );
    }
}

/// WP-D0-13 task 5: the fence and writer-lock keys are the scope's own family keys (`0x0F` with no tuple, `0x12`
/// with bucket and key), so another namespace's fence or lock is never read.
#[test]
fn the_fence_and_lock_keys_are_scoped() {
    let a = scope(1, 1);
    let b = scope(1, 2);
    let fa = NamespaceFenceKey.encode(&a).unwrap();
    assert_ne!(fa, NamespaceFenceKey.encode(&b).unwrap());
    assert_eq!(fa.last(), Some(&0x0F));
    let lock = WriterLockKey {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(b"k").unwrap(),
    };
    assert_ne!(lock.encode(&a).unwrap(), lock.encode(&b).unwrap());
}

/// S4.6 writer locks: `Guard::NoWriterLock`'s answer for a decoded record (nv-stx5's conditions). PRESERVE: a released
/// lock admits. DENY: active, orphaned and recovery-blocked refuse by their own codes, and an unknown state, kind or
/// format is `LK_UNSUPPORTED_RECORD`.
#[test]
fn the_writer_lock_guard_answers_by_the_records_state() {
    use nv_stx_metadata::records::writer_lock::WriterLock;
    let lock = |format_version, kind, state| WriterLock {
        format_version,
        kind,
        state,
        ..WriterLock::default()
    };
    assert!(super::writer_lock_admits(&lock(1, 1, 4)).is_ok());
    for (l, code) in [
        (lock(1, 1, 1), nv_stx_errors::lk::LK_LOCK_HELD),
        (lock(1, 2, 1), nv_stx_errors::lk::LK_LOCK_HELD),
        (lock(1, 1, 2), nv_stx_errors::lk::LK_LOCK_ORPHANED),
        (lock(1, 1, 3), nv_stx_errors::lk::LK_LOCK_RECOVERY_BLOCKED),
        (lock(1, 1, 0), nv_stx_errors::lk::LK_UNSUPPORTED_RECORD),
        (lock(1, 1, 5), nv_stx_errors::lk::LK_UNSUPPORTED_RECORD),
        (lock(1, 3, 4), nv_stx_errors::lk::LK_UNSUPPORTED_RECORD),
        (lock(2, 1, 4), nv_stx_errors::lk::LK_UNSUPPORTED_RECORD),
    ] {
        let e = super::writer_lock_admits(&l).unwrap_err();
        assert_eq!(e.code(), code, "{l:?}");
    }
}

/// S4.6 slice 3: `Guard::WriterLockHeld`'s answer for the record `apply` read (nv-stx5's ruling). ALLOW: the active
/// lock's own holder. DENY: absent `LK_FENCED`; the same holder after a break (released, counter + 1) `LK_FENCED`;
/// another counter or session `LK_FENCED`; another owner or epoch `LK_LOCK_HELD`; orphaned and recovery-blocked their
/// own codes.
#[test]
fn the_held_writer_lock_guard_admits_only_the_current_holder() {
    use nv_stx_metadata::records::writer_lock::{LockHolder, WriterLock};
    let active = WriterLock {
        format_version: 1,
        kind: 1,
        state: 1,
        owner_principal: vec![8; 16],
        owner_session: vec![9; 16],
        fencing_counter: 3,
        acquired_epoch: 1,
        ..WriterLock::default()
    };
    let holder = LockHolder {
        fencing_counter: 3,
        session: [9; 16],
        owner: [8; 16],
        namespace_epoch: 1,
    };
    assert!(super::writer_lock_held(Some(&active), &holder).is_ok());
    let code =
        |l: Option<&WriterLock>, h: &LockHolder| super::writer_lock_held(l, h).unwrap_err().code();
    assert_eq!(code(None, &holder), nv_stx_errors::lk::LK_FENCED);
    let broken = WriterLock {
        state: 4,
        fencing_counter: 4,
        ..active.clone()
    };
    assert_eq!(code(Some(&broken), &holder), nv_stx_errors::lk::LK_FENCED);
    let other = LockHolder {
        owner: [7; 16],
        ..holder
    };
    assert_eq!(code(Some(&active), &other), nv_stx_errors::lk::LK_LOCK_HELD);
    let orphaned = WriterLock {
        state: 2,
        ..active.clone()
    };
    assert_eq!(
        code(Some(&orphaned), &holder),
        nv_stx_errors::lk::LK_LOCK_ORPHANED
    );
    // DENY, every other field of the holder against the same Active record: another counter or session is LK_FENCED
    // (row 7), another acquired epoch LK_LOCK_HELD (row 6, nv-stx5's mapping); a released record at the same counter
    // (the token outlived its lock, row 4) LK_FENCED; a recovery-blocked record its own code
    for (what, record, h, want) in [
        (
            "other counter",
            active.clone(),
            LockHolder {
                fencing_counter: 2,
                ..holder
            },
            nv_stx_errors::lk::LK_FENCED,
        ),
        (
            "other session",
            active.clone(),
            LockHolder {
                session: [7; 16],
                ..holder
            },
            nv_stx_errors::lk::LK_FENCED,
        ),
        (
            "other epoch",
            active.clone(),
            LockHolder {
                namespace_epoch: 2,
                ..holder
            },
            nv_stx_errors::lk::LK_LOCK_HELD,
        ),
        (
            "released",
            WriterLock {
                state: 4,
                ..active.clone()
            },
            holder,
            nv_stx_errors::lk::LK_FENCED,
        ),
        (
            "recovery-blocked",
            WriterLock {
                state: 3,
                ..active.clone()
            },
            holder,
            nv_stx_errors::lk::LK_LOCK_RECOVERY_BLOCKED,
        ),
    ] {
        assert_eq!(code(Some(&record), &h), want, "{what}");
    }
}

/// D37: a batch read's pairs come back in any order and only for present keys; `get_many` answers one value per key,
/// in key order, `None` for an absent key and the same value for a key asked twice (never shifted or dropped).
#[test]
fn get_many_answers_in_key_order_with_absences_and_repeats() {
    let keys = vec![
        b"k3".to_vec(),
        b"k1".to_vec(),
        b"k9".to_vec(),
        b"k1".to_vec(),
    ];
    let pairs = vec![
        (b"k1".to_vec(), b"v1".to_vec()),
        (b"k3".to_vec(), b"v3".to_vec()),
    ];
    assert_eq!(
        in_key_order(&keys, pairs),
        vec![
            Some(b"v3".to_vec()),
            Some(b"v1".to_vec()),
            None,
            Some(b"v1".to_vec())
        ]
    );
    assert!(in_key_order(&[], Vec::new()).is_empty());
}

/// D37 (#962 review M1, #965's regression): every batch `batch_lens` makes has a largest possible answer under the
/// response cap of the client CP-019 actually builds (`client_config` starts from `tikv_client::Config::default()` and
/// never raises the cap; the cap is read from the client, not restated), and the batches cover the keys in order.
#[test]
fn batch_lens_keep_every_answer_under_the_client_cap() {
    let cap = tikv_client::Config::default().grpc_max_decoding_message_size;
    assert!(BATCH_ANSWER_BUDGET < cap);
    for key_len in [1, 60, nv_stx_metadata::key::MAX_KEY_LEN] {
        for max_value in [
            1,
            DIRECTORY_VALUE_MAX,
            PAGE_VALUE_MAX,
            nv_stx_metadata::value::MAX_VALUE_LEN,
        ] {
            let keys = vec![vec![0x5A; key_len]; 3000];
            let lens = batch_lens(&keys, max_value);
            assert_eq!(lens.iter().sum::<usize>(), keys.len());
            for n in lens {
                assert!((1..=MAX_BATCH_KEYS).contains(&n));
                let answer = n * (key_len + max_value + 64);
                assert!(
                    answer < cap,
                    "{n} keys of {key_len} B at {max_value} B answer {answer} B"
                );
            }
        }
    }
    assert!(batch_lens(&[], PAGE_VALUE_MAX).is_empty());
}

/// D37: with the keys the read plan really asks, a part-page read takes about 120 keys a batch (a 448-part assembly in
/// 4 round trips, not #965's 10 or the original 448) and a directory-row read the full 1,024 (896 rows in 1).
#[test]
fn batch_lens_size_page_and_directory_reads_by_their_own_values() {
    let a = scope(1, 2);
    let page_keys: Vec<Vec<u8>> = (1..=448u16)
        .map(|i| {
            let mut id = [0x33; 16];
            id[..2].copy_from_slice(&i.to_be_bytes());
            // D37 K2: an assembly's part pages all sit in the one object's group
            ManifestPageKey {
                bucket: BucketId::from_bytes([0x42; 16]).unwrap(),
                key: ObjectKey::from_wire_bytes(b"k").unwrap(),
                manifest: ManifestId::from_bytes(id).unwrap(),
                page: 0,
            }
            .encode(&a)
            .unwrap()
        })
        .collect();
    let pages = batch_lens(&page_keys, PAGE_VALUE_MAX);
    assert!(
        (100..=130).contains(&pages[0]),
        "part-page batch {}",
        pages[0]
    );
    assert_eq!(pages.len(), 4);
    let dir_keys: Vec<Vec<u8>> = (1..=896u16)
        .map(|i| {
            let mut id = [0x44; 16];
            id[..2].copy_from_slice(&i.to_be_bytes());
            RecordDirectoryKey {
                bucket: BucketId::from_bytes([0x42; 16]).unwrap(),
                key: ObjectKey::from_wire_bytes(b"k").unwrap(),
                record: RecordId::from_bytes(id).unwrap(),
            }
            .encode(&a)
            .unwrap()
        })
        .collect();
    assert_eq!(batch_lens(&dir_keys, DIRECTORY_VALUE_MAX), vec![896]);
}

/// D37: `DIRECTORY_VALUE_MAX` holds the largest RecordDirectory value R11 admits (8 placements, a key reference, a
/// 64-byte fingerprint, every integer at its widest varint), encoded by the store's own value encoder, with room to
/// spare for a larger value header.
#[test]
fn directory_value_max_holds_a_maximal_entry() {
    let a = scope(1, 2);
    let mut e = directory_entry(0x61);
    let mut p = e.placements[0].clone();
    p.placement_generation = u64::MAX;
    p.allocation_generation = u64::MAX;
    p.writer_epoch = u64::MAX;
    p.flush_profile = 0xFFFF;
    p.qualification = 0xFFFF;
    e.placements = vec![p; 8];
    e.logical_length = u64::MAX;
    e.stored_length = u64::MAX;
    e.live_generation = u64::MAX;
    e.protection_state = ProtectionState::Retired as i32;
    e.retiring_since_ts = Some(u64::MAX);
    e.pin_count_hint = u32::MAX;
    e.key_ref = vec![0x4B; 96];
    e.fingerprint = vec![0x46; 64];
    e.protection_receipt_generation = u64::MAX;
    e.payload_crc32c = u32::MAX;
    let key = RecordDirectoryKey {
        bucket: BucketId::from_bytes([0x42; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(b"k").unwrap(),
        record: RecordId::from_bytes([0x61; 16]).unwrap(),
    }
    .encode(&a)
    .unwrap();
    let stored = stored_record(&a, &key, &e, 0);
    // the store's own decoder admits it (a maximal entry, not an invalid one)
    decode_record::<RecordDirectoryEntry>(&key, &stored).unwrap();
    assert!(
        stored.len() + 1024 <= DIRECTORY_VALUE_MAX,
        "a maximal directory value is {} B",
        stored.len()
    );
}

/// A transaction's batched read (CompleteMultipartUpload's C3 part locks): the batches cover every distinct key once,
/// in ascending byte order, each sized by `batch_lens` at the store-wide value bound, whatever the caller's order.
/// Ascending part numbers are ascending keys, so the request order is the part order the per-key path took. (Two
/// Completes, or a Complete and an Abort, already serialise on the upload record, which each locks before its parts.)
#[test]
fn get_many_batches_lock_distinct_keys_in_ascending_order() {
    let s = scope(1, 2);
    let upload = nv_stx_types::id::UploadId::from_bytes([7; 16]).unwrap();
    let key = |part: u16| {
        nv_stx_metadata::authority::MultipartPartKey {
            bucket: BucketId::from_bytes([3; 16]).unwrap(),
            upload,
            part,
        }
        .encode(&s)
        .unwrap()
    };
    let ascending: Vec<Vec<u8>> = (1..=1000).map(key).collect();
    assert!(ascending.windows(2).all(|w| w[0] < w[1]));
    // the caller's order reversed, with a repeat: the batches are still the ascending distinct keys
    let mut asked: Vec<Vec<u8>> = ascending.iter().rev().cloned().collect();
    asked.push(key(500));
    let batches = read_batches(&asked);
    let lens: Vec<usize> = batches.iter().map(Vec::len).collect();
    assert_eq!(
        lens,
        batch_lens(&ascending, nv_stx_metadata::value::MAX_VALUE_LEN)
    );
    assert!(
        lens.len() > 1,
        "1,000 keys at the store-wide bound take several batches"
    );
    assert_eq!(batches.concat(), ascending);
    assert!(read_batches(&[]).is_empty());
}

#[test]
fn one_pc_is_off_for_the_hold_after_a_decline() {
    // never declined: every transaction tries one phase
    assert!(one_pc_allowed(0, 1));
    assert!(one_pc_allowed(0, u64::MAX));
    // a decline at 5,000 ms: the retry (and anything else begun in the hold) commits in two phases
    assert!(!one_pc_allowed(5_000, 5_000));
    assert!(!one_pc_allowed(5_000, 5_000 + ONE_PC_HOLD_MS - 1));
    assert!(one_pc_allowed(5_000, 5_000 + ONE_PC_HOLD_MS));
    // a clock read before the decline (another thread's stamp) never wraps into "allowed"
    assert!(!one_pc_allowed(5_000, 4_000));
}

#[test]
fn the_gate_holds_after_declined_and_its_stamp_is_never_zero() {
    let g = OnePcGate::default();
    assert!(g.allows());
    g.declined();
    // the stamp is milliseconds since the epoch plus 1, so a decline in the epoch's first millisecond is not "never"
    assert_ne!(g.0.load(Ordering::Relaxed), 0);
    assert!(
        !g.allows(),
        "a transaction begun right after a decline must commit in two phases"
    );
}

/// q90 Q1: a namespace's NodeWindow `0x1B` rows come back from one scan, one per node, each checked before release.
/// ALLOW: two nodes' rows under their own keys. DENY: a row whose body names another node (R9's rule: a barrier that
/// lifted its wait on the wrong node's mark would serve stale data), and a row stamped for another namespace (tenancy),
/// each fail the whole read closed; the write side refuses the misplaced body before it is stored.
#[test]
fn node_window_rows_scan_one_per_node_and_refuse_a_misplaced_or_foreign_row() {
    use nv_stx_metadata::authority::NodeWindowKey;
    use nv_stx_metadata::records::node_window::NodeWindow;
    use nv_stx_types::id::NodeId;
    let (a, b) = (scope(1, 2), scope(1, 3));
    let node = |n: u8| NodeId::from_bytes([n; 16]).unwrap();
    let window = |n: u8, buckets: &[u8]| NodeWindow {
        node: vec![n; 16],
        s: 200,
        mark: 150,
        buckets: buckets.iter().map(|b| vec![*b; 16]).collect(),
        epoch: 3,
        seen: 120,
        features: 0,
    };
    let at = |s: &MetadataScope, n: u8| NodeWindowKey { node: node(n) }.encode(s).unwrap();
    let row =
        |s: &MetadataScope, n: u8, w: &NodeWindow| (at(s, n), stored_record(s, &at(s, n), w, 0));
    // ALLOW: both nodes' rows, keys parsed back, bodies intact
    let got = scan_rows::<NodeWindow>(
        &a,
        vec![
            row(&a, 0x10, &window(0x10, &[1, 2])),
            row(&a, 0x20, &window(0x20, &[])),
        ],
    )
    .unwrap();
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].0, NodeWindowKey { node: node(0x10) });
    assert!(got[0].1.record.holds(&[1; 16], 150));
    assert!(!got[0].1.record.holds(&[1; 16], 149));
    // q90 Q4: the reader cache's seen survives the stored round trip
    assert_eq!(got[0].1.record.seen, 120);
    assert_eq!(got[1].0, NodeWindowKey { node: node(0x20) });
    assert!(got[1].1.record.buckets.is_empty());
    // DENY: node 0x20's body stored under node 0x10's key is malformed, on read and on write
    let misplaced = (
        at(&a, 0x10),
        stored_record(&a, &at(&a, 0x10), &window(0x20, &[1]), 0),
    );
    let r = scan_rows::<NodeWindow>(&a, vec![misplaced]);
    assert_eq!(code(&r.unwrap_err()), md::MD_VALUE_MALFORMED);
    assert_eq!(
        code(&check_self_key(&a, &window(0x20, &[1]), &at(&a, 0x10)).unwrap_err()),
        md::MD_VALUE_MALFORMED
    );
    check_self_key(&a, &window(0x10, &[1]), &at(&a, 0x10)).unwrap();
    // DENY (tenancy): B's row bytes planted at A's key fail A's read closed, never returned
    let foreign = (
        at(&a, 0x10),
        stored_record(&b, &at(&b, 0x10), &window(0x10, &[1]), 0),
    );
    let r = scan_rows::<NodeWindow>(&a, vec![row(&a, 0x20, &window(0x20, &[])), foreign]);
    assert_eq!(code(&r.unwrap_err()), md::MD_OWNERSHIP_MISMATCH);
}

/// q90 Q3 (Q1 review L3): a NodeWindow read never takes a full page for the whole namespace. ALLOW: a full page
/// answers where the next one starts (just past its last key), a short page ends the read. DENY: more rows than
/// `NODE_WINDOW_MAX`, or a page longer than `NODE_WINDOW_PAGE`, fails the read closed (`MD_BOUND_EXCEEDED`).
#[cfg(feature = "bed-config-source")]
#[test]
fn q90_node_window_pages_continue_past_a_full_page_and_fail_closed_past_the_bound() {
    use nv_stx_metadata::authority::NodeWindowKey;
    use nv_stx_metadata::records::node_window::NodeWindow;
    use nv_stx_types::id::NodeId;
    let a = scope(1, 2);
    let row = |i: usize| {
        let mut id = [0x01u8; 16];
        id[0] = u8::try_from(i >> 8).unwrap().wrapping_add(1);
        id[1] = u8::try_from(i & 0xFF).unwrap();
        let node = NodeId::from_bytes(id).unwrap();
        let key = NodeWindowKey { node }.encode(&a).unwrap();
        let w = NodeWindow {
            node: id.to_vec(),
            s: 10,
            mark: 5,
            buckets: Vec::new(),
            epoch: 1,
            seen: 0,
            features: 0,
        };
        let v = stored_record(&a, &key, &w, 0);
        (key, v)
    };
    let page = |from: usize, n: usize| (from..from + n).map(row).collect::<Vec<_>>();
    let full = usize::try_from(NODE_WINDOW_PAGE).unwrap();
    // ALLOW: a full page continues just past its last key, a short one ends
    let mut out = Vec::new();
    let first = page(0, full);
    let last = first.last().unwrap().0.clone();
    let next = node_window_page(first, &mut out)
        .unwrap()
        .expect("a full page continues");
    assert_eq!(next[..last.len()], last[..]);
    assert_eq!(next.len(), last.len() + 1);
    assert_eq!(node_window_page(page(full, 3), &mut out).unwrap(), None);
    assert_eq!(out.len(), full + 3);
    // DENY: past the bound, the read fails closed
    let mut out = Vec::new();
    for p in 0..NODE_WINDOW_MAX / full {
        assert!(
            node_window_page(page(p * full, full), &mut out)
                .unwrap()
                .is_some()
        );
    }
    assert_eq!(
        code(&node_window_page(page(NODE_WINDOW_MAX, 1), &mut out).unwrap_err()),
        md::MD_BOUND_EXCEEDED
    );
    // DENY: a page longer than the page bound is refused, never truncated
    let mut out = Vec::new();
    assert_eq!(
        code(&node_window_page(page(0, full + 1), &mut out).unwrap_err()),
        md::MD_BOUND_EXCEEDED
    );
}

/// S6.23 C1 (the writer lease): `member_lease_apply` over an in-memory row, the pure half of
/// `acquire_member_lease` / `renew_member_lease` (the transaction around it only reads the key, puts the bytes
/// and commits). Two processes A and B of one node. ALLOW: A acquires generation 1 at revision 1, renews at its revision;
/// B's acquire after a restart takes generation 2 over A's row (a takeover) and renews. DENY: A's renewal after B's
/// acquire is a Conflict and writes nothing (an old process never extends the node's lease); a fenced row stops its
/// holder's renewal and refuses every acquire; a stored row that does not decode, or names another node, is refused and
/// never overwritten.
#[test]
fn s623_c1_member_lease_acquire_and_renew_are_revision_cas_bound_to_a_generation() {
    use nv_stx_metadata::records::member_lease::{
        acquire_step, decode_member_lease, encode_member_lease, member_lease_key, renew_step,
    };
    const NODE: [u8; 16] = [0x4E; 16];
    const A: [u8; 16] = [0xA1; 16];
    const B: [u8; 16] = [0xB2; 16];
    type Decide = dyn Fn(Option<(&MemberLease, u64)>) -> Result<LeaseStep, MdCodecError>;
    let key = member_lease_key(&NODE).unwrap();
    // the row's committed bytes, as the transaction would leave them
    let mut store: Option<Vec<u8>> = None;
    let run = |store: &mut Option<Vec<u8>>, decide: &Decide| {
        let (answer, write) = member_lease_apply(&key, store.as_deref(), decide).unwrap();
        if let Some(v) = write {
            *store = Some(v);
        }
        answer
    };
    let acquire = |who: [u8; 16]| {
        move |s: Option<(&MemberLease, u64)>| acquire_step(s, &NODE, &who, 20_000, 5_000)
    };
    let renew = |who: [u8; 16], generation: u64, expected: Option<u64>| {
        move |s: Option<(&MemberLease, u64)>| renew_step(s, &who, generation, expected)
    };
    // ALLOW: A acquires and renews
    let MemberLeaseCas::Written {
        row,
        revision,
        took_over,
    } = run(&mut store, &acquire(A))
    else {
        panic!("A's acquire")
    };
    assert_eq!((row.generation, revision, took_over), (1, 1, false));
    let MemberLeaseCas::Written { row, revision, .. } = run(&mut store, &renew(A, 1, Some(1)))
    else {
        panic!("A's renewal")
    };
    assert_eq!((row.renew_seq, revision), (1, 2));
    // ALLOW: B (the restarted process) takes the next generation over A's row
    let MemberLeaseCas::Written {
        row,
        revision,
        took_over,
    } = run(&mut store, &acquire(B))
    else {
        panic!("B's acquire")
    };
    assert_eq!((row.generation, revision, took_over), (2, 3, true));
    let before = store.clone();
    // DENY: A, the older generation, renews after the re-acquire: a conflict, nothing written
    assert_eq!(
        run(&mut store, &renew(A, 1, Some(2))),
        MemberLeaseCas::Conflict
    );
    assert_eq!(
        run(&mut store, &renew(A, 1, None)),
        MemberLeaseCas::Conflict
    );
    assert_eq!(store, before, "a refused renewal wrote");
    // ALLOW: B renews its own generation
    assert!(matches!(
        run(&mut store, &renew(B, 2, Some(3))),
        MemberLeaseCas::Written { revision: 4, .. }
    ));
    // DENY: fenced (as slice C2 will write it): the holder's renewal stops, and no process acquires the row
    let (mut fenced, rev) = decode_member_lease(&key, store.as_deref().unwrap()).unwrap();
    fenced.fenced_at_generation = 2;
    store = Some(encode_member_lease(&key, &fenced, rev + 1).unwrap());
    let before = store.clone();
    assert_eq!(
        run(&mut store, &renew(B, 2, Some(rev + 1))),
        MemberLeaseCas::Fenced
    );
    assert_eq!(run(&mut store, &acquire(A)), MemberLeaseCas::Fenced);
    assert_eq!(store, before, "a fenced row was written");
    // DENY: a stored row that does not decode, or a row stored under another node's key, is refused (never overwritten)
    assert!(member_lease_apply(&key, Some(b"junk".as_slice()), acquire(A)).is_err());
    let other = member_lease_key(&[0x4F; 16]).unwrap();
    assert!(member_lease_apply(&other, before.as_deref(), acquire(A)).is_err());
}

/// S6.23 (the SEAM-03 owner's md.cleared_at gate): `caps_row_apply`, the NodeMdCapabilities `0x23` half of an acquire
/// and of a rejoin (both transactions put its bytes beside the lease row they write, and commit them together; a
/// renewal never calls it). ALLOW: A's acquire writes A's row at generation 1, revision 1, listing this binary's
/// KNOWN_CAPS (md.cleared_at included) with the transaction's TSO; B's acquire after a restart rewrites it at
/// generation 2, revision 2; the rejoin over a fenced row writes it at the rejoin's new generation; the gate then
/// counts the node at its current lease. DENY: a lease answer that wrote nothing (Conflict, Fenced) writes no row; a
/// stored row that does not decode is refused, never overwritten; after a downgraded binary's acquire, or (C2 (i)) its
/// rejoin at a new generation (a lease write with no capabilities row), the stored row is stale and the gate does not
/// count the node (m4). Field 6 `capable_since`: kept across B's restart and the rejoin (each found the row current and
/// listing md.cleared_at), so the gate's since stays the first acquire's; reset to the new TSO by the upgraded acquire
/// after the downgrade (the field 6 ruling's (b)).
#[test]
fn s623_caps_row_is_written_with_each_acquire_and_rejoin_at_its_generation() {
    use nv_stx_metadata::records::cluster_membership::{ClusterMembership, Member, MemberState};
    use nv_stx_metadata::records::member_lease::{acquire_step, member_lease_key, rejoin_step};
    use nv_stx_metadata::records::node_md_capabilities::{
        decode_node_md_capabilities, node_md_capabilities_key,
    };
    const NODE: [u8; 16] = [0x4E; 16];
    const A: [u8; 16] = [0xA1; 16];
    const B: [u8; 16] = [0xB2; 16];
    let lkey = member_lease_key(&NODE).unwrap();
    let ckey = node_md_capabilities_key(&NODE).unwrap();
    let (mut lease, mut caps): (Option<Vec<u8>>, Option<Vec<u8>>) = (None, None);
    // one acquire or rejoin transaction: the lease decision, then the capabilities row beside it
    let txn = |lease: &mut Option<Vec<u8>>,
               caps: &mut Option<Vec<u8>>,
               rejoin: bool,
               who: [u8; 16],
               tso: u64| {
        let (cas, value) = member_lease_apply(&lkey, lease.as_deref(), |s| {
            if rejoin {
                rejoin_step(s, &NODE, &who, 20_000, 5_000)
            } else {
                acquire_step(s, &NODE, &who, 20_000, 5_000)
            }
        })
        .unwrap();
        // the lease row as it was before this acquire (`lease`, not yet replaced) and the stored capabilities row
        let w = caps_row_apply(&cas, lease.as_deref(), caps.as_deref(), KNOWN_CAPS, tso).unwrap();
        if let Some(v) = value {
            *lease = Some(v);
            let (k, v) = w.clone().expect("a lease write carries its caps row");
            assert_eq!(k, ckey);
            *caps = Some(v);
        } else {
            assert!(w.is_none(), "no lease write, no caps row");
        }
        cas
    };
    let read = |caps: &Option<Vec<u8>>| {
        decode_node_md_capabilities(&ckey, caps.as_deref().unwrap()).unwrap()
    };
    let known: Vec<u32> = KNOWN_CAPS.iter().map(|c| u32::from(*c)).collect();
    // ALLOW: A's acquire
    txn(&mut lease, &mut caps, false, A, 100);
    let (row, rev) = read(&caps);
    assert_eq!(
        (
            row.instance.as_slice(),
            row.generation,
            rev,
            row.written_tso
        ),
        (A.as_slice(), 1, 1, 100)
    );
    assert_eq!(row.caps, known);
    assert!(row.lists(CLEARED_AT_CAP));
    assert_eq!(
        row.capable_since, 100,
        "a new row: capable since its acquire"
    );
    // ALLOW: B's acquire after a restart: the next generation, the next revision; capable_since kept (field 6: the
    // stored row was current for the pre-acquire lease and listed md.cleared_at)
    txn(&mut lease, &mut caps, false, B, 200);
    let (row, rev) = read(&caps);
    assert_eq!(
        (
            row.instance.as_slice(),
            row.generation,
            rev,
            row.capable_since
        ),
        (B.as_slice(), 2, 2, 100)
    );
    // DENY: a fenced row: the acquire writes neither row
    let (mut fenced, lrev) = decode_member_lease(&lkey, lease.as_deref().unwrap()).unwrap();
    fenced.fenced_at_generation = 2;
    lease = Some(encode_member_lease(&lkey, &fenced, lrev + 1).unwrap());
    let before = caps.clone();
    assert_eq!(
        txn(&mut lease, &mut caps, false, A, 300),
        MemberLeaseCas::Fenced
    );
    assert_eq!(caps, before);
    // ALLOW: the rejoin over the fence writes the row at the rejoin's generation
    txn(&mut lease, &mut caps, true, A, 400);
    let (row, rev) = read(&caps);
    assert_eq!(
        (
            row.instance.as_slice(),
            row.generation,
            rev,
            row.written_tso
        ),
        (A.as_slice(), 3, 3, 400)
    );
    assert_eq!(row.capable_since, 100, "the rejoin keeps it too");
    // the gate counts the node at its current lease; its since is capable_since, not the rejoin's TSO
    let current = decode_member_lease(&lkey, lease.as_deref().unwrap())
        .unwrap()
        .0;
    let record = ClusterMembership {
        cluster_epoch: 2,
        protocol_floor: 1,
        created_on_empty: false,
        members: vec![Member {
            node: NODE.to_vec(),
            state: MemberState::Joining as i32,
            instance_generation: 3,
            protocol: 1,
            fenced_at_generation: 0,
            windowless_acks: false,
            pending_buckets: Vec::new(),
            pending_all: false,
        }],
    };
    let gate = capability_gate_of(
        Some((&record, 5)),
        &[(Some(current.clone()), Some(row.clone()))],
        CLEARED_AT_CAP,
        None,
    );
    assert_eq!((gate.all_capable, gate.since_tso), (true, 100));
    // DENY (m4): a downgraded binary's acquire bumps the lease generation and writes no caps row: stale, not capable
    let (downgraded_cas, downgraded_bytes) = member_lease_apply(&lkey, lease.as_deref(), |s| {
        acquire_step(s, &NODE, &B, 20_000, 5_000)
    })
    .unwrap();
    let MemberLeaseCas::Written {
        row: downgraded, ..
    } = downgraded_cas
    else {
        panic!("the downgraded acquire")
    };
    assert!(
        !capability_gate_of(
            Some((&record, 5)),
            &[(Some(downgraded), Some(row.clone()))],
            CLEARED_AT_CAP,
            None,
        )
        .all_capable
    );
    // C2 (i): a REJOIN at a new generation by a binary that writes no 0x23 row leaves the gate not capable
    let (mut refenced, rrev) = decode_member_lease(&lkey, lease.as_deref().unwrap()).unwrap();
    refenced.fenced_at_generation = refenced.generation;
    let refenced_bytes = encode_member_lease(&lkey, &refenced, rrev + 1).unwrap();
    let MemberLeaseCas::Written {
        row: rejoined_old, ..
    } = member_lease_apply(&lkey, Some(refenced_bytes.as_slice()), |s| {
        rejoin_step(s, &NODE, &B, 20_000, 5_000)
    })
    .unwrap()
    .0
    else {
        panic!("the downgraded rejoin")
    };
    assert!(
        !capability_gate_of(
            Some((&record, 5)),
            &[(Some(rejoined_old), Some(row.clone()))],
            CLEARED_AT_CAP,
            None,
        )
        .all_capable,
        "a downgraded rejoin leaves the row stale"
    );
    // (b) of the field 6 ruling: the upgraded binary's next acquire over the downgraded lease finds the row stale, so
    // capable_since starts afresh at its own TSO
    let mut after_downgrade = downgraded_bytes;
    txn(&mut after_downgrade, &mut caps, false, A, 900);
    let (row, _) = read(&caps);
    assert_eq!(
        (row.generation, row.written_tso, row.capable_since),
        (5, 900, 900)
    );
    // DENY: a stored row that does not decode is refused, never overwritten
    let written = MemberLeaseCas::Written {
        row: current,
        revision: 9,
        took_over: false,
    };
    assert!(caps_row_apply(&written, None, Some(b"junk".as_slice()), KNOWN_CAPS, 1).is_err());
    assert_eq!(
        caps_row_apply(&MemberLeaseCas::Conflict, None, None, KNOWN_CAPS, 1).unwrap(),
        None
    );
}

/// S6.23 M2/M8: `cluster_membership_apply` over an in-memory record, the pure half of `put_cluster_membership`
/// (the transaction around it only reads the key, puts the bytes and commits). ALLOW: X creates the record from the
/// seed (its own entry Joining, Y Declared-seeded); Y joins at the next revision; a node outside the seed adds itself.
/// DENY (race): a second creator expecting no record, and a writer at a stale revision, are `MD_CONFLICT` and write
/// nothing. DENY (security, M8): X rewriting Y's entry (state, generation, removal) is `MD_SCOPE_VIOLATION` and writes
/// nothing. A stored record that does not decode is refused, never overwritten.
#[test]
fn s623_m2_m8_cluster_membership_is_a_revision_cas_of_own_entries_only() {
    use nv_stx_metadata::records::cluster_membership::{
        ClusterMembership, Member, MemberState, cluster_membership_key, decode_cluster_membership,
    };
    const X: [u8; 16] = [0x58; 16];
    const Y: [u8; 16] = [0x59; 16];
    const Z: [u8; 16] = [0x5A; 16];
    let joining = |n: [u8; 16], g: u64| Member {
        node: n.to_vec(),
        state: MemberState::Joining as i32,
        instance_generation: g,
        protocol: 1,
        fenced_at_generation: 0,
        windowless_acks: false,
        pending_buckets: Vec::new(),
        pending_all: false,
    };
    let key = cluster_membership_key().unwrap();
    let mut store: Option<Vec<u8>> = None;
    let run = |store: &mut Option<Vec<u8>>,
               writer: [u8; 16],
               expected: Option<u64>,
               new: &ClusterMembership| {
        let r = cluster_membership_apply(&key, store.as_deref(), &writer, expected, new);
        if let Ok((_, v)) = &r {
            *store = Some(v.clone());
        }
        r.map(|(rev, _)| rev).map_err(|e| e.code())
    };
    let created = ClusterMembership {
        cluster_epoch: 1,
        protocol_floor: 1,
        created_on_empty: true,
        members: vec![joining(X, 1), Member::seeded(Y)],
    };
    // ALLOW: X creates the record from the seed
    assert_eq!(run(&mut store, X, None, &created), Ok(1));
    let snapshot = store.clone();
    // DENY (race): Y also found no record and creates it: MD_CONFLICT, nothing written; it re-reads instead
    let y_seed = ClusterMembership {
        members: vec![Member::seeded(X), joining(Y, 1)],
        ..created.clone()
    };
    assert_eq!(run(&mut store, Y, None, &y_seed), Err(md::MD_CONFLICT));
    assert_eq!(store, snapshot, "a losing creator wrote");
    // ALLOW: Y joins over the record it re-read
    let (read, rev) = decode_cluster_membership(&key, store.as_deref().unwrap()).unwrap();
    let mut y_joined = read.clone();
    y_joined.members[1] = joining(Y, 4);
    assert_eq!(run(&mut store, Y, Some(rev), &y_joined), Ok(2));
    // DENY (race): a writer at the stale revision 1
    let mut stale = y_joined.clone();
    stale.members[0] = joining(X, 2);
    let snapshot = store.clone();
    assert_eq!(run(&mut store, X, Some(1), &stale), Err(md::MD_CONFLICT));
    assert_eq!(store, snapshot);
    // DENY (M8): X rewrites Y's entry: its state, its generation, its removal
    let mut y_active = y_joined.clone();
    y_active.members[1].state = MemberState::Active as i32;
    let mut y_gen = y_joined.clone();
    y_gen.members[1].instance_generation = 9;
    let mut y_gone = y_joined.clone();
    y_gone.members.remove(1);
    for new in [&y_active, &y_gen, &y_gone] {
        assert_eq!(
            run(&mut store, X, Some(2), new),
            Err(md::MD_SCOPE_VIOLATION)
        );
        assert_eq!(store, snapshot, "a refused write wrote");
    }
    // ALLOW: X updates its own entry; Z (outside the seed) adds itself
    assert_eq!(run(&mut store, X, Some(2), &stale), Ok(3));
    let mut z_added = stale.clone();
    z_added.members.push(joining(Z, 1));
    assert_eq!(run(&mut store, Z, Some(3), &z_added), Ok(4));
    // DENY: a stored record that does not decode is refused, never overwritten
    assert!(
        cluster_membership_apply(&key, Some(b"junk".as_slice()), &X, Some(4), &z_added).is_err()
    );
}

/// SKEW-STALE-READ (nv-stx5's Q2 (a), the SEAM-03 co-owners' conditions 1 and 2) through CP-019's put: ALLOW, X's
/// windowless flag, set by its creating join at floor 2, survives an UNRELATED member's CAS (Y joins over the record it
/// decoded) and X then clears it itself. DENY: a write by Y that drops X's flag (what a re-encode by a binary without
/// tag 6 would do) is `MD_SCOPE_VIOLATION`, nothing written; a flag-carrying record at floor 1 is never stored; X setting
/// its flag again outside a join is `MD_SCOPE_VIOLATION`.
#[test]
fn skew_the_windowless_flag_survives_an_unrelated_cas_and_only_its_member_clears_it() {
    use nv_stx_metadata::records::cluster_membership::{
        ClusterMembership, Member, MemberState, cluster_membership_key, decode_cluster_membership,
    };
    const X: [u8; 16] = [0x58; 16];
    const Y: [u8; 16] = [0x59; 16];
    let joining = |n: [u8; 16], g: u64, windowless_acks: bool| Member {
        node: n.to_vec(),
        state: MemberState::Joining as i32,
        instance_generation: g,
        protocol: 2,
        fenced_at_generation: 0,
        windowless_acks,
        pending_buckets: Vec::new(),
        pending_all: false,
    };
    let key = cluster_membership_key().unwrap();
    let mut store: Option<Vec<u8>> = None;
    let run = |store: &mut Option<Vec<u8>>,
               writer: [u8; 16],
               expected: Option<u64>,
               new: &ClusterMembership| {
        let r = cluster_membership_apply(&key, store.as_deref(), &writer, expected, new);
        if let Ok((_, v)) = &r {
            *store = Some(v.clone());
        }
        r.map(|(rev, _)| rev).map_err(|e| e.code())
    };
    // DENY: the flag under floor 1 is never stored
    let low = ClusterMembership {
        cluster_epoch: 1,
        protocol_floor: 1,
        created_on_empty: true,
        members: vec![joining(X, 1, true)],
    };
    assert!(run(&mut store, X, None, &low).is_err());
    assert_eq!(store, None);
    // ALLOW: X creates the record alone, windowless, at floor 2
    let created = ClusterMembership {
        protocol_floor: 2,
        ..low
    };
    assert_eq!(run(&mut store, X, None, &created), Ok(1));
    // ALLOW: Y joins over the record it decoded: X's flag survives
    let (read, rev) = decode_cluster_membership(&key, store.as_deref().unwrap()).unwrap();
    let mut y_joined = read.clone();
    y_joined.members.push(joining(Y, 1, false));
    assert_eq!(run(&mut store, Y, Some(rev), &y_joined), Ok(2));
    let (read, rev) = decode_cluster_membership(&key, store.as_deref().unwrap()).unwrap();
    assert!(
        read.member(&X).unwrap().windowless_acks,
        "X's flag lost to Y's CAS"
    );
    // DENY: Y writing X's entry without the flag (a tag-6-blind re-encode)
    let snapshot = store.clone();
    let mut dropped = read.clone();
    dropped.members[0].windowless_acks = false;
    dropped.members[1].state = MemberState::Active as i32;
    assert_eq!(
        run(&mut store, Y, Some(rev), &dropped),
        Err(md::MD_SCOPE_VIOLATION)
    );
    assert_eq!(store, snapshot, "a refused write wrote");
    // ALLOW: X clears its own flag
    let mut cleared = read.clone();
    cleared.members[0].windowless_acks = false;
    assert_eq!(run(&mut store, X, Some(rev), &cleared), Ok(3));
    // DENY: X sets it again outside a join (same generation, Joining)
    let snapshot = store.clone();
    assert_eq!(
        run(&mut store, X, Some(3), &read),
        Err(md::MD_SCOPE_VIOLATION)
    );
    assert_eq!(store, snapshot);
}

/// S6.23 M6a: `release_apply`, the pure half of `release_member` (the pessimistic transaction around it reads the
/// keys locked, puts the bytes and commits). ALLOW: X releases Y, unchanged since the observation: the record at the next
/// revision with Y Fenced at its lease generation and the epoch + 1, Y's lease row fenced, its window row settled and
/// departed at `s`, the listed buckets counted. Refused, nothing written (`Changed`): the record at another revision, the
/// lease or window row at another revision than observed, Y already Fenced. DENY (M8): a release by Y itself or by a
/// Declared member is `MD_SCOPE_VIOLATION`.
#[test]
fn s623_m6a_release_apply_writes_only_over_the_observation() {
    use nv_stx_metadata::records::cluster_membership::{
        ClusterMembership, Member, cluster_membership_key, decode_cluster_membership,
    };
    use nv_stx_metadata::records::node_window::{NODE_WINDOW_DEPARTED, NodeWindow};
    const X: [u8; 16] = [0x58; 16];
    const Y: [u8; 16] = [0x59; 16];
    const Z: [u8; 16] = [0x5A; 16];
    let joining = |n: [u8; 16], g: u64| Member {
        node: n.to_vec(),
        state: MemberState::Joining as i32,
        instance_generation: g,
        protocol: 1,
        fenced_at_generation: 0,
        windowless_acks: false,
        pending_buckets: Vec::new(),
        pending_all: false,
    };
    let rec = ClusterMembership {
        cluster_epoch: 3,
        protocol_floor: 1,
        created_on_empty: true,
        members: vec![joining(X, 1), joining(Y, 4), Member::seeded(Z)],
    };
    let rkey = cluster_membership_key().unwrap();
    let rval = encode_cluster_membership(&rkey, &rec, 7).unwrap();
    let lkey = member_lease_key(&Y).unwrap();
    let lease = MemberLease {
        node: Y.to_vec(),
        instance: vec![0xA1; 16],
        generation: 5,
        renew_seq: 2,
        ttl_ms: 20_000,
        renew_ms: 5_000,
        fenced_at_generation: 0,
    };
    let lval = encode_member_lease(&lkey, &lease, 11).unwrap();
    let ns = NamespaceScope {
        tenant: nv_stx_types::id::TenantId::from_bytes([0x31; 16]).unwrap(),
        namespace: nv_stx_types::id::NamespaceId::from_bytes([0x32; 16]).unwrap(),
    };
    let wkey = {
        use nv_stx_metadata::authority::NamespaceKey as _;
        NodeWindowKey {
            node: nv_stx_types::id::NodeId::from_bytes(Y).unwrap(),
        }
        .encode_in(&ns)
        .unwrap()
    };
    let row = NodeWindow {
        node: Y.to_vec(),
        s: 50,
        mark: 40,
        buckets: vec![vec![1; 16], vec![2; 16]],
        epoch: 2,
        seen: 30,
        features: 0,
    };
    let wval = node_window_value(&ns, &wkey, &row, 9).unwrap();
    let windows = vec![(ns, wkey.clone(), Some(wval))];
    let seen = (Some(11), vec![Some(9)]);
    let hkey = nv_stx_metadata::records::infra_audit::infra_audit_head_key(0).unwrap();
    let ids = crate::membership_audit::ReleaseAuditIds {
        event_id: nv_stx_types::id::AuditEventId::from_bytes([0xA7; 16]).unwrap(),
        occurred_ns: 1,
    };
    let apply =
        |rval: &[u8], writer: [u8; 16], expected: u64, seen: (Option<u64>, Vec<Option<u64>>)| {
            release_apply(
                (&rkey, Some(rval)),
                (&lkey, Some(&lval)),
                &windows,
                &writer,
                &Y,
                expected,
                seen,
                100,
                &ReleaseAudit {
                    head: (&hkey, None),
                    row_at_next: false,
                    sealed_through: 0,
                    ids: &ids,
                },
            )
        };
    // ALLOW
    let (out, writes) = apply(&rval, X, 7, seen.clone()).unwrap();
    assert_eq!(
        out,
        ReleaseOutcome::Released {
            cluster_epoch: 4,
            pending_buckets: 2,
            audit_seq: 1
        }
    );
    // the record, the lease row, the window row, then (S6.23 M6b-1) the audit event and the infrastructure head
    assert_eq!(writes.len(), 5);
    let (new, rev) = decode_cluster_membership(&rkey, &writes[0].1).unwrap();
    let y = new.member(&Y).unwrap();
    assert_eq!(
        (
            rev,
            y.member_state(),
            y.fenced_at_generation,
            y.instance_generation
        ),
        (8, MemberState::Fenced, 5, 5)
    );
    let (l, lrev) = decode_member_lease(&lkey, &writes[1].1).unwrap();
    assert_eq!((l.fenced_at_generation, lrev), (5, 12));
    let w = decode_record::<NodeWindow>(&wkey, &writes[2].1).unwrap();
    assert!(w.record.buckets.is_empty() && w.record.features & NODE_WINDOW_DEPARTED != 0);
    assert_eq!((w.record.s, w.record.mark, w.revision), (100, 100, 10));
    // Changed: another record revision, a renewal or a row write since the observation, an already fenced victim
    for (expected, seen) in [
        (6, seen.clone()),
        (7, (Some(12), vec![Some(9)])),
        (7, (Some(11), vec![Some(10)])),
        (7, (Some(11), vec![None])),
    ] {
        assert_eq!(
            apply(&rval, X, expected, seen).unwrap(),
            (ReleaseOutcome::Changed, Vec::new())
        );
    }
    let fenced = encode_cluster_membership(&rkey, &new, 7).unwrap();
    assert_eq!(
        apply(&fenced, X, 7, seen.clone()).unwrap().0,
        ReleaseOutcome::Changed
    );
    // DENY (M8): the victim itself, a Declared member
    for writer in [Y, Z] {
        assert_eq!(
            apply(&rval, writer, 7, seen.clone()).map_err(|e| e.code()),
            Err(md::MD_SCOPE_VIOLATION)
        );
    }
}

/// S6.23 M6a, the per-victim release rule (XO MAJOR, nv-stx3 option 2) as `release_apply` decides it over the values its
/// transaction read: on a record NOT `created_on_empty` (a bed source that names its namespaces, every normal bed):
/// (1) ALLOW: a never-booted victim (no lease row, no window row) is released; (2) DENY: a victim with a window row and
/// no lease row (a possible pre-protocol writer) is never released, nothing written; (3) ALLOW: a victim with a lease
/// row (an M-aware process) is released, its window row settled. On a `created_on_empty` record the window row alone
/// does not refuse.
#[test]
fn s623_m6a_release_rule_is_per_victim_inside_the_transaction() {
    use nv_stx_metadata::records::cluster_membership::{ClusterMembership, Member};
    use nv_stx_metadata::records::node_window::NodeWindow;
    const X: [u8; 16] = [0x58; 16];
    const Y: [u8; 16] = [0x59; 16];
    // q162: an entry declaring windowless acks needs protocol floor 2 (SKEW-STALE-READ): a flagged Y's record is at 2,
    // or at Y's protocol when higher (q163: floor 3 lets an entry list its pending buckets)
    let floor = |y: &Member| {
        if y.windowless_acks {
            y.protocol.max(2)
        } else {
            1
        }
    };
    let rec = |empty: bool, y: Member| ClusterMembership {
        cluster_epoch: 3,
        protocol_floor: floor(&y),
        created_on_empty: empty,
        members: vec![
            Member {
                node: X.to_vec(),
                state: MemberState::Active as i32,
                instance_generation: 1,
                protocol: floor(&y),
                fenced_at_generation: 0,
                windowless_acks: false,
                pending_buckets: Vec::new(),
                pending_all: false,
            },
            y,
        ],
    };
    let joining_y = Member {
        node: Y.to_vec(),
        state: MemberState::Joining as i32,
        instance_generation: 5,
        protocol: 1,
        fenced_at_generation: 0,
        windowless_acks: false,
        pending_buckets: Vec::new(),
        pending_all: false,
    };
    let rkey = cluster_membership_key().unwrap();
    let lkey = member_lease_key(&Y).unwrap();
    let lval = encode_member_lease(
        &lkey,
        &MemberLease {
            node: Y.to_vec(),
            instance: vec![0xA1; 16],
            generation: 5,
            renew_seq: 2,
            ttl_ms: 20_000,
            renew_ms: 5_000,
            fenced_at_generation: 0,
        },
        11,
    )
    .unwrap();
    let ns = NamespaceScope {
        tenant: nv_stx_types::id::TenantId::from_bytes([0x31; 16]).unwrap(),
        namespace: nv_stx_types::id::NamespaceId::from_bytes([0x32; 16]).unwrap(),
    };
    let wkey = {
        use nv_stx_metadata::authority::NamespaceKey as _;
        NodeWindowKey {
            node: nv_stx_types::id::NodeId::from_bytes(Y).unwrap(),
        }
        .encode_in(&ns)
        .unwrap()
    };
    let row = NodeWindow {
        node: Y.to_vec(),
        s: 50,
        mark: 40,
        buckets: vec![vec![1; 16]],
        epoch: 2,
        seen: 30,
        features: 0,
    };
    let wval = node_window_value(&ns, &wkey, &row, 9).unwrap();
    let hkey = nv_stx_metadata::records::infra_audit::infra_audit_head_key(0).unwrap();
    let ids = crate::membership_audit::ReleaseAuditIds {
        event_id: nv_stx_types::id::AuditEventId::from_bytes([0xA7; 16]).unwrap(),
        occurred_ns: 1,
    };
    let apply = |empty: bool, y: Member, lease: bool, window: bool| {
        let rval = encode_cluster_membership(&rkey, &rec(empty, y), 7).unwrap();
        let windows = vec![(ns, wkey.clone(), window.then(|| wval.clone()))];
        release_apply(
            (&rkey, Some(&rval)),
            (&lkey, lease.then_some(lval.as_slice())),
            &windows,
            &X,
            &Y,
            7,
            (lease.then_some(11), vec![window.then_some(9)]),
            100,
            &ReleaseAudit {
                head: (&hkey, None),
                row_at_next: false,
                sealed_through: 0,
                ids: &ids,
            },
        )
        .unwrap()
    };
    // (1) ALLOW: never booted (Declared-seeded, no lease row, no window row) on a named-namespace bed
    let (out, writes) = apply(false, Member::seeded(Y), false, false);
    assert_eq!(
        out,
        ReleaseOutcome::Released {
            cluster_epoch: 4,
            pending_buckets: 0,
            audit_seq: 1
        }
    );
    assert_eq!(
        writes.len(),
        3,
        "only the record and its audit record (event, head): no lease row, no window row"
    );
    // (2) DENY: a window row and no lease row (a possible pre-protocol writer): never released, nothing written
    for y in [Member::seeded(Y), joining_y.clone()] {
        assert_eq!(
            apply(false, y, false, true),
            (ReleaseOutcome::NotAllowed, Vec::new())
        );
    }
    // (3) ALLOW: an M-aware victim (its lease row read) with a window row
    let (out, writes) = apply(false, joining_y.clone(), true, true);
    assert_eq!(
        out,
        ReleaseOutcome::Released {
            cluster_epoch: 4,
            pending_buckets: 1,
            audit_seq: 1
        }
    );
    assert_eq!(writes.len(), 5);
    // a created_on_empty record: the window row alone does not refuse
    assert!(matches!(
        apply(true, Member::seeded(Y), false, true).0,
        ReleaseOutcome::Released { .. }
    ));
    // the rule itself
    assert!(release_allowed(true, false, true, false));
    assert!(release_allowed(false, true, true, false));
    assert!(release_allowed(false, false, false, false));
    assert!(!release_allowed(false, false, true, false));
    // q162 option A: a victim declaring windowless acks is never released, whatever else holds
    for (empty, lease, window) in [
        (true, false, false),
        (false, true, false),
        (false, true, true),
    ] {
        assert!(!release_allowed(empty, lease, window, true));
    }
    // q162 option A, DENY inside the transaction: an M-aware victim (lease row, no window row) whose entry declares
    // windowless acks is NotAllowed, nothing written; ALLOW: the same victim with the flag cleared is released
    let flagged_y = Member {
        state: MemberState::Active as i32,
        protocol: 2,
        windowless_acks: true,
        ..joining_y.clone()
    };
    for empty in [false, true] {
        assert_eq!(
            apply(empty, flagged_y.clone(), true, false),
            (ReleaseOutcome::NotAllowed, Vec::new()),
            "a flagged member was released (created_on_empty {empty})"
        );
    }
    // q163 (C2 implements B instead of the q162 A default, 20 Nov 2026), floor-mixed DENY: at floor 3 a flagged member
    // that lists nothing (one flagged while the floor was 2 lists nothing for that flag period) is still NotAllowed
    let unlisted_y = Member {
        protocol: 3,
        ..flagged_y.clone()
    };
    assert_eq!(
        apply(false, unlisted_y.clone(), true, false),
        (ReleaseOutcome::NotAllowed, Vec::new()),
        "a flagged member with no list was released at floor 3"
    );
    // q163 ALLOW: the same member listing its bucket under floor 3 is released (its list keeps the bucket refused on the
    // other members), and the released record keeps the list on its Fenced entry
    let listing_y = Member {
        pending_buckets: vec![vec![1; 16]],
        ..unlisted_y
    };
    let (out, writes) = apply(false, listing_y, true, false);
    assert!(
        matches!(out, ReleaseOutcome::Released { .. }),
        "a listing member was kept: {out:?}"
    );
    let (stored, _) = writes
        .iter()
        .find(|(k, _)| k.as_slice() == rkey.as_slice())
        .map(|(_, v)| decode_cluster_membership(&rkey, v).unwrap())
        .expect("the record is written");
    let y = stored.member(&Y).expect("Y's entry");
    assert_eq!(y.member_state(), MemberState::Fenced);
    assert_eq!(
        y.pending_buckets,
        vec![vec![1; 16]],
        "the list survives the release"
    );
    let cleared_y = Member {
        windowless_acks: false,
        ..flagged_y
    };
    assert!(matches!(
        apply(false, cleared_y, true, false).0,
        ReleaseOutcome::Released { .. }
    ));
}

/// S6.23 M6b-1 (the XO's ruling q135; nv-stx3's SEAM-18 rulings of 16 November 2026): a release and its PROVISIONAL
/// `top.membership.changed` record are one write set. ALLOW: over a head at `next_seq` 5 the release writes exactly one
/// infrastructure AuditEvent `0x12`, at seq 5, and the head at 6 (its next revision), and SEAM-18's decoder reads back
/// (victim, releaser, the new epoch, N, PROVISIONAL, the TSO, no FINAL count); an absent head starts at seq 1; lag 921
/// (`warn`) is still admitted. DENY: a `Changed` or `NotAllowed` answer writes nothing (no record); a head at the
/// mutation-floor (lag 922) or the recovery-floor refuses the whole release with `TEL_AUDIT_RESERVE_FULL` (no
/// membership change without its record); a head that does not decode and a row already at `next_seq` are
/// `MD_VALUE_MALFORMED`.
#[test]
fn s623_m6b1_a_release_and_its_provisional_record_are_one_write_set() {
    use nv_stx_errors::tel;
    use nv_stx_metadata::records::admin_audit::AdminAuditHead;
    use nv_stx_metadata::records::cluster_membership::{ClusterMembership, Member};
    use nv_stx_metadata::records::infra_audit::{
        decode_infra_audit_event, decode_infra_audit_head, encode_infra_audit_head,
        infra_audit_event_key, infra_audit_head_key,
    };
    use nv_stx_metadata::records::node_window::NodeWindow;
    use nv_stx_telemetry::audit::proto::{StreamKind, TopMembershipStatus, audit_details::Details};
    const X: [u8; 16] = [0x58; 16];
    const Y: [u8; 16] = [0x59; 16];
    let joining = |n: [u8; 16], g: u64| Member {
        node: n.to_vec(),
        state: MemberState::Joining as i32,
        instance_generation: g,
        protocol: 1,
        fenced_at_generation: 0,
        windowless_acks: false,
        pending_buckets: Vec::new(),
        pending_all: false,
    };
    let rec = |empty: bool| ClusterMembership {
        cluster_epoch: 3,
        protocol_floor: 1,
        created_on_empty: empty,
        members: vec![joining(X, 1), joining(Y, 4)],
    };
    let rkey = cluster_membership_key().unwrap();
    let lkey = member_lease_key(&Y).unwrap();
    let ns = NamespaceScope {
        tenant: nv_stx_types::id::TenantId::from_bytes([0x31; 16]).unwrap(),
        namespace: nv_stx_types::id::NamespaceId::from_bytes([0x32; 16]).unwrap(),
    };
    let wkey = {
        use nv_stx_metadata::authority::NamespaceKey as _;
        NodeWindowKey {
            node: nv_stx_types::id::NodeId::from_bytes(Y).unwrap(),
        }
        .encode_in(&ns)
        .unwrap()
    };
    let row = NodeWindow {
        node: Y.to_vec(),
        s: 50,
        mark: 40,
        buckets: vec![vec![1; 16], vec![2; 16]],
        epoch: 2,
        seen: 30,
        features: 0,
    };
    let windows = vec![(
        ns,
        wkey.clone(),
        Some(node_window_value(&ns, &wkey, &row, 9).unwrap()),
    )];
    let hkey = infra_audit_head_key(0).unwrap();
    let ids = crate::membership_audit::ReleaseAuditIds {
        event_id: nv_stx_types::id::AuditEventId::from_bytes([0xA7; 16]).unwrap(),
        occurred_ns: 1_793_000_000_000_000_000,
    };
    let head_at =
        |n: u64| encode_infra_audit_head(&hkey, &AdminAuditHead { next_seq: n }, n - 1).unwrap();
    // created_on_empty, no lease row, one window row listing two buckets: released unless `expected` moved
    let run = |empty: bool, expected: u64, head: Option<&[u8]>, row_at_next: bool| {
        let rval = encode_cluster_membership(&rkey, &rec(empty), 7).unwrap();
        release_apply(
            (&rkey, Some(&rval)),
            (&lkey, None),
            &windows,
            &X,
            &Y,
            expected,
            (None, vec![Some(9)]),
            100,
            &ReleaseAudit {
                head: (&hkey, head),
                row_at_next,
                sealed_through: 0,
                ids: &ids,
            },
        )
    };
    let family = |w: &[(Vec<u8>, Vec<u8>)], f: u8| -> Vec<(Vec<u8>, Vec<u8>)> {
        w.iter()
            .filter(|(k, _)| k.get(2) == Some(&f))
            .cloned()
            .collect()
    };
    // ALLOW: over head 5, one event at 5 and the head at 6
    let head5 = head_at(5);
    let (out, writes) = run(true, 7, Some(&head5), false).unwrap();
    assert_eq!(
        out,
        ReleaseOutcome::Released {
            cluster_epoch: 4,
            pending_buckets: 2,
            audit_seq: 5
        }
    );
    let events = family(&writes, 0x12);
    assert_eq!(events.len(), 1, "exactly one record per release");
    let ekey = infra_audit_event_key(0, 5).unwrap();
    assert_eq!(events[0].0, ekey);
    let heads = family(&writes, 0x13);
    assert_eq!(heads.len(), 1);
    assert_eq!(
        decode_infra_audit_head(&hkey, &heads[0].1).unwrap(),
        (AdminAuditHead { next_seq: 6 }, 5)
    );
    let (body, _) = decode_infra_audit_event(&ekey, &events[0].1).unwrap();
    let decoded = nv_stx_telemetry::audit::decode(body.as_bytes()).unwrap();
    let ev = decoded.event();
    assert_eq!(
        (ev.kind_code, ev.action),
        (nv_stx_telemetry::audit::kinds::TOP_MEMBERSHIP_CHANGED, 111)
    );
    let stream = ev.stream.as_ref().unwrap();
    assert_eq!(
        (stream.stream_kind, stream.partition.as_slice()),
        (StreamKind::T2 as i32, &[0u8, 0][..])
    );
    let Some(Details::TopMembershipChanged(m)) =
        ev.details.as_ref().and_then(|d| d.details.as_ref())
    else {
        panic!("not top.membership.changed: {:?}", ev.details);
    };
    assert_eq!(
        (
            m.member.as_slice(),
            m.released_by.as_slice(),
            m.cluster_epoch,
            m.pending_buckets,
            m.status,
            m.release_tso,
            m.late_published,
            m.dropped
        ),
        (
            &Y[..],
            &X[..],
            4,
            2,
            TopMembershipStatus::Provisional as i32,
            100,
            0,
            0
        )
    );
    // S6.23 S2b (q135): the durable record read back names the lost buckets themselves, sorted, not truncated
    assert_eq!(
        (m.released_buckets.as_slice(), m.released_buckets_truncated),
        (&[[1u8; 16], [2u8; 16]].concat()[..], false),
        "the record names the released member's buckets"
    );
    // ALLOW: an absent head starts the stream at seq 1; lag 921 (warn) is admitted
    let (out, writes) = run(true, 7, None, false).unwrap();
    assert!(matches!(out, ReleaseOutcome::Released { audit_seq: 1, .. }));
    assert_eq!(
        family(&writes, 0x12)[0].0,
        infra_audit_event_key(0, 1).unwrap()
    );
    let warn = head_at(922);
    assert!(matches!(
        run(true, 7, Some(&warn), false).unwrap().0,
        ReleaseOutcome::Released { audit_seq: 922, .. }
    ));
    // DENY: Changed (another record revision) and NotAllowed (a window row, no lease row, not created_on_empty)
    assert_eq!(
        run(true, 6, Some(&head5), false).unwrap(),
        (ReleaseOutcome::Changed, Vec::new())
    );
    assert_eq!(
        run(false, 7, Some(&head5), false).unwrap(),
        (ReleaseOutcome::NotAllowed, Vec::new())
    );
    // DENY: the reserve floors refuse the whole release, nothing written
    for n in [923, 1005] {
        let full = head_at(n);
        assert_eq!(
            run(true, 7, Some(&full), false).map_err(|e| e.code()),
            Err(tel::TEL_AUDIT_RESERVE_FULL),
            "next_seq {n}"
        );
    }
    // DENY: a corrupt head, a row already at next_seq
    assert_eq!(
        run(true, 7, Some(b"junk".as_slice()), false).map_err(|e| e.code()),
        Err(md::MD_VALUE_MALFORMED)
    );
    assert_eq!(
        run(true, 7, Some(&head5), true).map_err(|e| e.code()),
        Err(md::MD_VALUE_MALFORMED)
    );
}

/// S6.23 M6a (review HIGH-2), the membership fence's pure halves. Freshness is judged on TiKV time only: the fence
/// timestamp `X` (the transaction's latest for_update_ts, every lock held) against the commit TSO of this process's
/// own last lease write; within `fresh_ms` no read, at or past it (or with no lease write known, as in a start replay) the own row is read. A row fenced at any
/// generation refuses; an absent row (no process of the protocol ever held it) or an unfenced one admits.
#[test]
fn s623_m6a_member_fence_reads_unless_fresh_on_tikv_time() {
    let ts = |ms: u64| ms << 18;
    // no own lease write known (a start replay, before the lease): always read
    assert!(fence_needs_read(ts(1_000_000), 0, 19_000));
    // fresh: X within L of the renewal's commit, the logical part ignored
    assert!(!fence_needs_read(
        ts(1_018_999) | 7,
        ts(1_000_000) | 3,
        19_000
    ));
    // DENY the skip: X at or past L after it (a pause between the transaction's begin and its locks lands here)
    assert!(fence_needs_read(ts(1_019_000), ts(1_000_000), 19_000));
    assert!(fence_needs_read(ts(1_600_000), ts(1_000_000), 19_000));
    let mut row = MemberLease {
        node: vec![0x59; 16],
        instance: vec![0xA1; 16],
        generation: 5,
        renew_seq: 2,
        ttl_ms: 20_000,
        renew_ms: 5_000,
        fenced_at_generation: 0,
    };
    // ALLOW: no row, an unfenced row
    assert!(!member_row_fenced(None));
    assert!(!member_row_fenced(Some(&row)));
    // DENY: the release's fence
    row.fenced_at_generation = 5;
    assert!(member_row_fenced(Some(&row)));
}

/// S6.23 M6a stall guard (XO, 15 November 2026): a fresh `X` obtained `fresh_ms` or more ago on the monotonic clock
/// (a stall between the last lock and the prewrite) takes the read path at `X`; a fresh `X` obtained moments ago does
/// not, and a stale `X` reads whatever its age.
#[test]
fn s623_m6a_member_fence_reads_after_a_stall() {
    let ts = |ms: u64| ms << 18;
    let (fresh_ms, renewed) = (19_000, ts(1_000_000) | 3);
    let fresh_x = Some(ts(1_010_000));
    // ALLOW: fresh on TiKV time, a small elapsed: no read
    assert_eq!(
        fence_read_at_aged(
            ts(1_009_000),
            fresh_x,
            renewed,
            fresh_ms,
            Duration::from_millis(3)
        ),
        None
    );
    assert_eq!(
        fence_read_at_aged(
            ts(1_009_000),
            fresh_x,
            renewed,
            fresh_ms,
            Duration::from_millis(18_999)
        ),
        None
    );
    // DENY the skip: fresh on TiKV time but obtained L or more ago: the read at X
    for age in [19_000, 60_000] {
        assert_eq!(
            fence_read_at_aged(
                ts(1_009_000),
                fresh_x,
                renewed,
                fresh_ms,
                Duration::from_millis(age)
            ),
            fresh_x
        );
    }
    // a stale X reads with no elapsed at all
    assert_eq!(
        fence_read_at_aged(
            ts(1_009_000),
            Some(ts(1_019_000)),
            renewed,
            fresh_ms,
            Duration::ZERO
        ),
        Some(ts(1_019_000))
    );
}

/// S6.23 M6a (XO, 15 November 2026: TSO is ~22 % of a c1 PUT on arm64), the fence takes no TSO of its own: its `X` is
/// the transaction's own latest `for_update_ts` (vendored patch 0010), the start timestamp when it locked nothing.
/// A fresh pessimistic commit admits with no read at all (`None`: no snapshot, so no timestamp); a stale one reads at
/// exactly that `X`, never a newer one. DENY: a transaction begun before a release whose head lock lost to the later
/// DELETE is retaken at a fresh `for_update_ts`, which raises `X` past the release, so it reads and is refused.
/// (No in-process TiKV/PD double exists for `TikvAuthority`, the client's mock being `#[cfg(test)]` inside the
/// vendored crate, so the count of TSO calls is pinned through this decision, the only input of
/// `check_member_fence`, whose read is a pinned `snapshot_at(Some(x))`.)
#[test]
fn s623_m6a_member_fence_takes_no_tso_of_its_own() {
    let ts = |ms: u64| ms << 18;
    let (fresh_ms, renewed) = (19_000, ts(1_000_000) | 3);
    // X: the latest for_update_ts, the start timestamp without a lock (only unlocked inserts), never below the start
    assert_eq!(
        fence_ts(ts(1_000_100), Some(ts(1_000_250) | 9)),
        ts(1_000_250) | 9
    );
    assert_eq!(fence_ts(ts(1_000_100), None), ts(1_000_100));
    assert_eq!(fence_ts(ts(1_000_100), Some(ts(1_000_100))), ts(1_000_100));
    // ALLOW, fresh: begun and last locked within L of the renewal (or the renewal came after its last lock): no read
    assert_eq!(
        fence_read_at(ts(1_010_000), Some(ts(1_018_999)), renewed, fresh_ms),
        None
    );
    assert_eq!(
        fence_read_at(ts(990_000), Some(ts(995_000)), renewed, fresh_ms),
        None
    );
    assert_eq!(fence_read_at(ts(1_010_000), None, renewed, fresh_ms), None);
    // stale or no anchor: the read is at the transaction's own X
    assert_eq!(
        fence_read_at(ts(1_010_000), Some(ts(1_019_000) | 1), renewed, fresh_ms),
        Some(ts(1_019_000) | 1)
    );
    assert_eq!(
        fence_read_at(ts(1_010_000), Some(ts(1_010_000)), 0, fresh_ms),
        Some(ts(1_010_000))
    );
    // DENY: begun fresh (start 1_005_000); the release commits at 1_030_000 and a DELETE at 1_031_000; the head lock
    // first asked at the start timestamp loses to the DELETE (PessimisticRetry) and is retaken at 1_031_500: X is that
    // retake, past L, so the own row is read at it, sees the release's fence, and the commit is refused
    let x = fence_read_at(ts(1_005_000), Some(ts(1_031_500)), renewed, fresh_ms);
    assert_eq!(x, Some(ts(1_031_500)));
    let fenced = MemberLease {
        node: vec![0x59; 16],
        instance: vec![0xA1; 16],
        generation: 5,
        renew_seq: 2,
        ttl_ms: 20_000,
        renew_ms: 5_000,
        fenced_at_generation: 5,
    };
    assert!(x.is_some() && member_row_fenced(Some(&fenced)));
}

/// S6.23 J1a, the pure half of `bed_put_node_window`'s listing check: only the buckets a write ADDS to the row are read
/// for update (a rewrite of the same listing, or a drop, reads none), and only an `Active` bucket record admits one.
/// DENY: absent, `Deleting`. ALLOW: `Active`. The commit-time conflict with DeleteBucket is TiKV's (Lock write on the
/// bucket key): scenario S42 of `tikv-pd-fit` on a real TiKV.
#[cfg(feature = "bed-config-source")]
#[test]
fn s623_j1a_a_listing_reads_only_its_added_buckets_and_admits_only_active_ones() {
    use nv_stx_metadata::records::node_window::NodeWindow;
    let w = |buckets: &[u8]| NodeWindow {
        node: vec![0x58; 16],
        s: 10,
        mark: 5,
        buckets: buckets.iter().map(|b| vec![*b; 16]).collect(),
        epoch: 1,
        seen: 0,
        features: 0,
    };
    let b = |x: u8| [x; 16];
    // a first row adds everything it lists; a later one only what the stored row lacks
    assert_eq!(
        node_window_adds(None, &w(&[0x30, 0x31])),
        vec![&b(0x30)[..], &b(0x31)[..]]
    );
    assert_eq!(
        node_window_adds(Some(&w(&[0x30])), &w(&[0x30, 0x31])),
        vec![&b(0x31)[..]]
    );
    assert!(node_window_adds(Some(&w(&[0x30, 0x31])), &w(&[0x30, 0x31])).is_empty());
    assert!(node_window_adds(Some(&w(&[0x30, 0x31])), &w(&[0x31])).is_empty());
    // DENY: no bucket record, or a Deleting one; ALLOW: Active
    let rec = |state: BucketState| BucketRecord {
        state: state as i32,
        ..Default::default()
    };
    assert!(!listing_admitted(None));
    assert!(!listing_admitted(Some(&rec(BucketState::Deleting))));
    assert!(listing_admitted(Some(&rec(BucketState::Active))));
}

/// S4.2 task 4 slice 1 (SEAM-03 §3.15): `Guard::RecordLive` admits a reuse pin only against a live entry at the
/// writer's generation; every other entry is the conflict a writer answers with a fresh record.
#[test]
fn record_live_admits_only_a_live_entry_at_its_generation() {
    let mut e = directory_entry(0x61);
    e.protection_state = ProtectionState::Protected as i32;
    e.live_generation = 7;
    // ALLOW: Protected at the expected generation
    record_live(Some(&e), 7).unwrap();
    // DENY (XO ruling 13 Nov, SEAM-03 L1734): UnderProtected, below its target protection, even at the generation
    e.protection_state = ProtectionState::UnderProtected as i32;
    assert_eq!(
        code(&record_live(Some(&e), 7).unwrap_err()),
        md::MD_CONFLICT
    );
    e.protection_state = ProtectionState::Protected as i32;
    // DENY: another generation (retired or flipped since the writer read it), and no entry at all
    assert_eq!(
        code(&record_live(Some(&e), 6).unwrap_err()),
        md::MD_CONFLICT
    );
    assert_eq!(
        code(&record_live(Some(&e), 8).unwrap_err()),
        md::MD_CONFLICT
    );
    assert_eq!(code(&record_live(None, 7).unwrap_err()), md::MD_CONFLICT);
    // DENY: not yet published, or being reclaimed, even at the expected generation
    for s in [
        ProtectionState::Staged,
        ProtectionState::Retiring,
        ProtectionState::Retired,
    ] {
        e.protection_state = s as i32;
        assert_eq!(
            code(&record_live(Some(&e), 7).unwrap_err()),
            md::MD_CONFLICT,
            "{s:?}"
        );
    }
    // a state this build does not know is malformed, never admitted
    for c in [0, 99] {
        e.protection_state = c;
        assert_eq!(
            code(&record_live(Some(&e), 7).unwrap_err()),
            md::MD_VALUE_MALFORMED
        );
    }
}

/// The RecordOwner `0x2B` row names the group the entry lives in (D37 K2); a malformed bucket or key is refused.
#[test]
fn record_entry_key_is_the_owners_group() {
    use nv_stx_metadata::records::record_directory::RecordOwner;
    let record = RecordId::from_bytes([0x61; 16]).unwrap();
    let owner = RecordOwner {
        record_id: vec![0x61; 16],
        bucket_id: vec![0x42; 16],
        key: b"photos/1.jpg".to_vec(),
        generation: vec![0x47; 16],
        staging_lease: vec![0x4C; 16],
    };
    assert_eq!(
        record_entry_key(&owner, record).unwrap(),
        RecordDirectoryKey {
            bucket: BucketId::from_bytes([0x42; 16]).unwrap(),
            key: ObjectKey::from_wire_bytes(b"photos/1.jpg").unwrap(),
            record,
        }
    );
    for bad in [
        RecordOwner {
            bucket_id: vec![0; 16],
            ..owner.clone()
        },
        RecordOwner {
            bucket_id: vec![0x42; 15],
            ..owner.clone()
        },
        RecordOwner {
            key: Vec::new(),
            ..owner.clone()
        },
    ] {
        assert_eq!(
            code(&record_entry_key(&bad, record).unwrap_err()),
            md::MD_VALUE_MALFORMED
        );
    }
}

/// S3.5 slice 2 (SEAM-03 INV-MD-39; the SEAM-03 owner's two-mismatch rule, mirroring md.binding-settings): on the
/// store path an ObjectVersion's header requires `md.lineage` (SEAM-02 §3.12 0x0005) exactly when its body carries
/// field 24 `lineage_ref`. `check_caps_rule` runs on every write (the commit) and every read (`decode_record`).
/// PRESERVE: an ordinary version with no capability, and a lineage version with it, are written and read back.
/// DENY: the capability without field 24, and field 24 without the capability, are both refused on write and on read.
#[test]
fn s35_lineage_capability_exactly_when_field_24_on_write_and_read() {
    use nv_stx_metadata::records::publication::{EntryKind, ManifestRootRef, Representation};
    let a = scope(1, 2);
    let key = ObjectVersionKey {
        bucket: BucketId::from_bytes([0x42; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(b"photos/1.jpg").unwrap(),
        generation: nv_stx_types::id::InternalGenerationId::from_bytes([0x44; 16]).unwrap(),
    }
    .encode(&a)
    .unwrap();
    let ordinary = ObjectVersion {
        generation: vec![0x44; 16],
        version_seq: 1,
        public_version: 2,
        kind: EntryKind::Object as i32,
        commit_id: vec![0x33; 16],
        committed_at_ns: 1,
        logical_length: 5,
        etag: b"\"e\"".to_vec(),
        manifest_root: Some(ManifestRootRef {
            manifest_id: vec![0x34; 16],
            page_count: 1,
            root_digest: vec![0x35; 32],
            page_format_version: 1,
        }),
        representation: Some(Representation {
            encryption_profile: vec![0x36; 16],
            pipeline_digest_alg: 1,
            pipeline_digest: vec![0x37; 32],
            record_format_version: 1,
        }),
        policy_generation: 4,
        owner_principal: vec![6; 16],
        ..Default::default()
    };
    let derived = ObjectVersion {
        lineage_ref: vec![0x47; 16],
        ..ordinary.clone()
    };
    // the writer's header: the body's own capabilities (`Record::required_caps`), or the ones a broken writer set
    let stored = |v: &ObjectVersion, caps: Vec<u16>| {
        let header = ValueHeader {
            required_caps: caps,
            record_revision: 1,
            ..header_of::<ObjectVersion>(&a).unwrap()
        };
        let mut body = Vec::new();
        v.encode_body(&mut body).unwrap();
        let (kh, _) = validate_key(&key).unwrap();
        (
            check_caps_rule(&header, &body),
            encode_value(&kh, &header, &body).unwrap(),
        )
    };
    // PRESERVE: what the writer sets (none for an ordinary version, md.lineage for a derived one) passes both paths
    assert!(ordinary.required_caps().is_empty());
    assert_eq!(derived.required_caps(), vec![LINEAGE_CAP]);
    for v in [&ordinary, &derived] {
        let (write, bytes) = stored(v, v.required_caps());
        write.unwrap();
        assert_eq!(
            decode_record::<ObjectVersion>(&key, &bytes).unwrap().record,
            *v
        );
    }
    // DENY: md.lineage on an ordinary version, and field 24 without md.lineage (or under another capability only)
    for (v, caps) in [
        (&ordinary, vec![LINEAGE_CAP]),
        (&derived, vec![]),
        (&derived, vec![BINDING_SETTINGS_CAP]),
    ] {
        let (write, bytes) = stored(v, caps.clone());
        assert_eq!(
            code(&write.unwrap_err()),
            md::MD_VALUE_MALFORMED,
            "write {caps:?}"
        );
        assert_eq!(
            code(&decode_record::<ObjectVersion>(&key, &bytes).unwrap_err()),
            md::MD_VALUE_MALFORMED,
            "read {caps:?}"
        );
    }
    // the broker implements md.lineage: it is a known capability, so a derived version is never refused as unknown
    assert!(KNOWN_CAPS.contains(&LINEAGE_CAP));
}

/// S3.5 (b) (SEAM-03 INV-MD-39; the SEAM-03 co-owner's ruling of 18 November 2026, the md.binding-settings pattern): on
/// the store path a PluginBinding's header requires `md.binding-output` (SEAM-02 §3.12 0x0008) exactly when its body
/// carries field 17 `output`. `check_caps_rule` runs on every write (the commit) and every read (`decode_record`).
/// PRESERVE: a binding without output and no capability, one with output and the capability, and one with settings and
/// output and both capabilities, are written and read back. DENY: the capability without field 17, and field 17
/// without the capability (or under the settings capability only), are refused on write and on read. An older reader
/// (this broker's known set without 0x0008) answers `MD_UNKNOWN_REQUIRED_CAPABILITY`, never `MD_VALUE_MALFORMED`.
#[test]
fn s35b_binding_output_capability_exactly_when_field_17_on_write_and_read() {
    use nv_stx_metadata::authority::PluginBindingKey;
    use nv_stx_metadata::records::binding_settings::BINDING_OUTPUT_CAP;
    use nv_stx_metadata::records::plugin_binding::{
        BindingOutput, DesiredState, EffectiveState, HookMode, Subscription,
    };
    let a = scope(1, 2);
    let key = PluginBindingKey::binding(
        BucketId::from_bytes([0x42; 16]).unwrap(),
        nv_stx_types::id::BindingId::from_bytes([0x44; 16]).unwrap(),
        1,
    )
    .unwrap()
    .encode(&a)
    .unwrap();
    let plain = PluginBinding {
        binding_id: vec![0x44; 16],
        generation: 1,
        bucket_id: vec![0x42; 16],
        installation_id: vec![0x55; 16],
        installation_generation: 1,
        release_digest: vec![0xAB; 32],
        schema_digest: vec![0xCD; 32],
        desired_state: DesiredState::Enabled as i32,
        effective_state: EffectiveState::Active as i32,
        subscriptions: vec![Subscription {
            hook: 8,
            mode: HookMode::Async as i32,
            required: false,
            deadline_ms: 0,
        }],
        order: 1,
        ..Default::default()
    };
    let grant = nv_stx_types::id::DestinationGrantId::from_bytes([0x6D; 16]).unwrap();
    let with = PluginBinding {
        output: Some(BindingOutput::of(grant)),
        ..plain.clone()
    };
    let both = PluginBinding {
        settings: Some(br#"{"mode":"observe"}"#.to_vec()),
        ..with.clone()
    };
    let stored = |v: &PluginBinding, caps: Vec<u16>| {
        let header = ValueHeader {
            required_caps: caps,
            record_revision: 1,
            ..header_of::<PluginBinding>(&a).unwrap()
        };
        let mut body = Vec::new();
        v.encode_body(&mut body).unwrap();
        let (kh, _) = validate_key(&key).unwrap();
        (
            check_caps_rule(&header, &body),
            encode_value(&kh, &header, &body).unwrap(),
        )
    };
    // PRESERVE: what the writer sets passes both paths
    assert!(Record::required_caps(&plain).is_empty());
    assert_eq!(Record::required_caps(&with), vec![BINDING_OUTPUT_CAP]);
    assert_eq!(
        Record::required_caps(&both),
        vec![BINDING_SETTINGS_CAP, BINDING_OUTPUT_CAP]
    );
    for v in [&plain, &with, &both] {
        let (write, bytes) = stored(v, Record::required_caps(v));
        write.unwrap();
        let back = decode_record::<PluginBinding>(&key, &bytes).unwrap().record;
        assert_eq!(back, *v);
    }
    assert_eq!(
        decode_record::<PluginBinding>(&key, &stored(&with, vec![BINDING_OUTPUT_CAP]).1)
            .unwrap()
            .record
            .output
            .unwrap()
            .grant()
            .unwrap(),
        grant
    );
    // DENY: md.binding-output without field 17, and field 17 without it (or under md.binding-settings only)
    for (v, caps) in [
        (&plain, vec![BINDING_OUTPUT_CAP]),
        (&with, vec![]),
        (&both, vec![BINDING_SETTINGS_CAP]),
    ] {
        let (write, bytes) = stored(v, caps.clone());
        assert_eq!(
            code(&write.unwrap_err()),
            md::MD_VALUE_MALFORMED,
            "write {caps:?}"
        );
        assert_eq!(
            code(&decode_record::<PluginBinding>(&key, &bytes).unwrap_err()),
            md::MD_VALUE_MALFORMED,
            "read {caps:?}"
        );
    }
    // an older reader (the known set before 0x0008) refuses a binding with output naming the capability it lacks
    let (kh, _) = validate_key(&key).unwrap();
    let older: Vec<u16> = KNOWN_CAPS
        .iter()
        .copied()
        .filter(|c| *c != BINDING_OUTPUT_CAP)
        .collect();
    let bytes = stored(&with, vec![BINDING_OUTPUT_CAP]).1;
    let refused = nv_stx_metadata::value::decode_value(&kh, &bytes, &older).unwrap_err();
    assert_eq!(
        code(&MdError::from(refused)),
        md::MD_UNKNOWN_REQUIRED_CAPABILITY
    );
    // a binding without output stays readable by that older reader
    assert!(nv_stx_metadata::value::decode_value(&kh, &stored(&plain, vec![]).1, &older).is_ok());
    assert!(KNOWN_CAPS.contains(&BINDING_OUTPUT_CAP));
    assert!(KNOWN_CAPS.windows(2).all(|w| w[0] < w[1]), "ascending");
}

/// PluginBinding field 30 `created_by` (SEAM-03 INV-MD-39; the SEAM-03 owner's ruling, the md.binding-output pattern):
/// on the store path the header requires `md.binding-created-by` (SEAM-02 §3.12 0x0009) exactly when the body carries
/// field 30. ALLOW: a binding without a creator and no capability, and one with a creator and the capability, are
/// written and read back. DENY: the capability without field 30, and field 30 without it (or under md.binding-output
/// only), are refused on write and on read. An older reader (this broker's known set without 0x0009) answers
/// `MD_UNKNOWN_REQUIRED_CAPABILITY`, never `MD_VALUE_MALFORMED`, and still reads a binding without a creator.
#[test]
fn binding_created_by_capability_exactly_when_field_30_on_write_and_read() {
    use nv_stx_metadata::authority::PluginBindingKey;
    use nv_stx_metadata::records::binding_settings::{BINDING_CREATED_BY_CAP, BINDING_OUTPUT_CAP};
    use nv_stx_metadata::records::plugin_binding::{
        DesiredState, EffectiveState, HookMode, Subscription,
    };
    let a = scope(1, 2);
    let key = PluginBindingKey::binding(
        BucketId::from_bytes([0x42; 16]).unwrap(),
        nv_stx_types::id::BindingId::from_bytes([0x44; 16]).unwrap(),
        1,
    )
    .unwrap()
    .encode(&a)
    .unwrap();
    let plain = PluginBinding {
        binding_id: vec![0x44; 16],
        generation: 1,
        bucket_id: vec![0x42; 16],
        installation_id: vec![0x55; 16],
        installation_generation: 1,
        release_digest: vec![0xAB; 32],
        schema_digest: vec![0xCD; 32],
        desired_state: DesiredState::Enabled as i32,
        effective_state: EffectiveState::Active as i32,
        subscriptions: vec![Subscription {
            hook: 8,
            mode: HookMode::Async as i32,
            required: false,
            deadline_ms: 0,
        }],
        order: 1,
        ..Default::default()
    };
    let with = PluginBinding {
        created_by: Some(vec![0x7A; 16]),
        ..plain.clone()
    };
    let stored = |v: &PluginBinding, caps: Vec<u16>| {
        let header = ValueHeader {
            required_caps: caps,
            record_revision: 1,
            ..header_of::<PluginBinding>(&a).unwrap()
        };
        let mut body = Vec::new();
        v.encode_body(&mut body).unwrap();
        let (kh, _) = validate_key(&key).unwrap();
        (
            check_caps_rule(&header, &body),
            encode_value(&kh, &header, &body).unwrap(),
        )
    };
    // ALLOW: what the writer sets passes both paths
    assert!(Record::required_caps(&plain).is_empty());
    assert_eq!(Record::required_caps(&with), vec![BINDING_CREATED_BY_CAP]);
    for v in [&plain, &with] {
        let (write, bytes) = stored(v, Record::required_caps(v));
        write.unwrap();
        assert_eq!(
            decode_record::<PluginBinding>(&key, &bytes).unwrap().record,
            *v
        );
    }
    // DENY: the capability without field 30, and field 30 without it (or under md.binding-output only)
    for (v, caps) in [
        (&plain, vec![BINDING_CREATED_BY_CAP]),
        (&with, vec![]),
        (&with, vec![BINDING_OUTPUT_CAP]),
    ] {
        let (write, bytes) = stored(v, caps.clone());
        assert_eq!(
            code(&write.unwrap_err()),
            md::MD_VALUE_MALFORMED,
            "write {caps:?}"
        );
        assert_eq!(
            code(&decode_record::<PluginBinding>(&key, &bytes).unwrap_err()),
            md::MD_VALUE_MALFORMED,
            "read {caps:?}"
        );
    }
    // an older reader (the known set before 0x0009) refuses a binding with a creator, naming the capability it lacks
    let (kh, _) = validate_key(&key).unwrap();
    let older: Vec<u16> = KNOWN_CAPS
        .iter()
        .copied()
        .filter(|c| *c != BINDING_CREATED_BY_CAP)
        .collect();
    let bytes = stored(&with, vec![BINDING_CREATED_BY_CAP]).1;
    let refused = nv_stx_metadata::value::decode_value(&kh, &bytes, &older).unwrap_err();
    assert_eq!(
        code(&MdError::from(refused)),
        md::MD_UNKNOWN_REQUIRED_CAPABILITY
    );
    assert!(nv_stx_metadata::value::decode_value(&kh, &stored(&plain, vec![]).1, &older).is_ok());
    assert!(KNOWN_CAPS.contains(&BINDING_CREATED_BY_CAP));
    assert!(KNOWN_CAPS.windows(2).all(|w| w[0] < w[1]), "ascending");
}

/// S6.23 (SEAM-03 INV-MD-39; the SEAM-03 owner's ruling, the md.lineage pattern): on the store path an ObjectHead's
/// header requires `md.cleared_at` (SEAM-02 §3.12 0x0006) exactly when its body carries a non-zero field 10
/// `cleared_at_tso`. ALLOW: the stamp sets the capability (`Record::required_caps`) and a zero stamp does not; both are
/// written and read back. DENY: a stamped head whose header lacks the capability, and the capability on an unstamped
/// head, are refused `MD_VALUE_MALFORMED` on write and on read. An older reader (known caps without 0x0006) answers a
/// stamped head `MD_UNKNOWN_REQUIRED_CAPABILITY`, never `MD_VALUE_MALFORMED`, and still reads an unstamped one.
#[test]
fn s623_cleared_at_capability_exactly_when_stamped_on_write_and_read() {
    let a = scope(1, 2);
    let key = ObjectHeadKey {
        bucket: BucketId::from_bytes([0x42; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(b"photos/1.jpg").unwrap(),
    }
    .encode(&a)
    .unwrap();
    let unstamped = ObjectHead {
        current: Vec::new(),
        current_kind: 0,
        last_version_seq: 1,
        null_version: Vec::new(),
        manifest_root: None,
        summary: None,
        head_revision: 1,
        last_commit_id: vec![0x33; 16],
        payload_inline: false,
        cleared_at_tso: 0,
    };
    let stamped = ObjectHead {
        cleared_at_tso: (1_793_664_000_000 << 18) | 3,
        ..unstamped.clone()
    };
    let stored = |h: &ObjectHead, caps: Vec<u16>| {
        let header = ValueHeader {
            required_caps: caps,
            record_revision: 1,
            ..header_of::<ObjectHead>(&a).unwrap()
        };
        let mut body = Vec::new();
        h.encode_body(&mut body).unwrap();
        let (kh, _) = validate_key(&key).unwrap();
        (
            check_caps_rule(&header, &body),
            encode_value(&kh, &header, &body).unwrap(),
        )
    };
    // ALLOW: the stamp sets the capability, a zero stamp does not
    assert!(Record::required_caps(&unstamped).is_empty());
    assert_eq!(Record::required_caps(&stamped), vec![CLEARED_AT_CAP]);
    for h in [&unstamped, &stamped] {
        let (write, bytes) = stored(h, Record::required_caps(h));
        write.unwrap();
        assert_eq!(
            decode_record::<ObjectHead>(&key, &bytes).unwrap().record,
            *h
        );
    }
    // DENY: a stamped head without md.cleared_at (or under another capability only), md.cleared_at on an unstamped one
    for (h, caps) in [
        (&stamped, vec![]),
        (&stamped, vec![LINEAGE_CAP]),
        (&unstamped, vec![CLEARED_AT_CAP]),
    ] {
        let (write, bytes) = stored(h, caps.clone());
        assert_eq!(
            code(&write.unwrap_err()),
            md::MD_VALUE_MALFORMED,
            "write {caps:?}"
        );
        assert_eq!(
            code(&decode_record::<ObjectHead>(&key, &bytes).unwrap_err()),
            md::MD_VALUE_MALFORMED,
            "read {caps:?}"
        );
    }
    // an older reader: its known caps lack 0x0006, so a stamped head is unknown-required, never malformed
    let old_caps = [BINDING_SETTINGS_CAP, LINEAGE_CAP];
    let (kh, _) = validate_key(&key).unwrap();
    let (_, stamped_bytes) = stored(&stamped, vec![CLEARED_AT_CAP]);
    assert_eq!(
        code(&MdError::from(
            decode_value(&kh, &stamped_bytes, &old_caps).unwrap_err()
        )),
        md::MD_UNKNOWN_REQUIRED_CAPABILITY
    );
    let (_, unstamped_bytes) = stored(&unstamped, vec![]);
    decode_value(&kh, &unstamped_bytes, &old_caps).unwrap();
    assert!(KNOWN_CAPS.contains(&CLEARED_AT_CAP));
    assert!(KNOWN_CAPS.windows(2).all(|w| w[0] < w[1]), "ascending");
}

/// (S3.5 key-on M2, SEAM-03 OD-MD-06) A `Guard::PolicyGuards` declared before the lock request puts its keys in that
/// request after the first key (and after the NoWriterLock key) and before the outbox partition head, which stays last;
/// held keys are never locked again; one declared after the request is checked at once and adds no key. The oracle for
/// the guard keys is each record's own typed key builder, not the shared mapping the guard uses.
#[test]
fn policy_guard_keys_lock_after_the_first_key_and_before_the_outbox_head() {
    use nv_stx_metadata::authority::{
        OutboxPartitionHeadKey, PolicyStripeKey, PrincipalMirrorKey, StripeScope,
    };
    use nv_stx_types::{PolicyGuardKey, PolicyGuardSet};
    let s = scope(1, 1);
    let ns = NamespaceScope {
        tenant: TenantId::from_bytes([1; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([1; 16]).unwrap(),
    };
    let photos = BucketId::from_bytes([0x30; 16]).unwrap();
    let owner = PrincipalId::from_bytes([0x0F; 16]).unwrap();
    let object = ObjectKey::from_wire_bytes(b"out/1").unwrap();
    let head = ObjectHeadKey {
        bucket: photos,
        key: object.clone(),
    }
    .encode(&s)
    .unwrap();
    let version = ObjectVersionKey {
        bucket: photos,
        key: object.clone(),
        generation: generation(9),
    }
    .encode(&s)
    .unwrap();
    let outbox = OutboxPartitionHeadKey { partition: 3 }.encode(&s).unwrap();
    let lock = WriterLockKey {
        bucket: photos,
        key: object,
    }
    .encode(&s)
    .unwrap();
    let g = |n| core::num::NonZeroU64::new(n).unwrap();
    let set = PolicyGuardSet::new(vec![
        (PolicyGuardKey::NsPolicy { stripe: 0 }, g(4)),
        (PolicyGuardKey::BucketPolicy { bucket: photos }, g(7)),
        (PolicyGuardKey::PrincipalMirror { principal: owner }, g(9)),
    ])
    .unwrap();
    let guarded: Vec<Vec<u8>> = vec![
        PolicyStripeKey {
            scope: StripeScope::Namespace,
            stripe: 0,
        }
        .encode(&s)
        .unwrap(),
        PolicyStripeKey {
            scope: StripeScope::Bucket(photos),
            stripe: 0,
        }
        .encode(&s)
        .unwrap(),
        PrincipalMirrorKey { principal: owner }.encode(&s).unwrap(),
    ];
    let mut d = crate::lb_adapter::policy_guards::Deferred::default();
    assert!(d.declare(&ns, set.clone(), [0; 16]).unwrap().is_none());
    assert_eq!(d.keys(), guarded.as_slice());
    let none = std::collections::HashMap::new();
    let order = ahead_order(
        vec![head.clone(), version.clone(), outbox.clone()],
        core::slice::from_ref(&lock),
        d.keys(),
        &none,
    );
    let at = |k: &Vec<u8>| order.iter().position(|o| o == k).unwrap();
    assert_eq!(at(&head), 0, "the head stays first: {order:?}");
    assert_eq!(at(&outbox), order.len() - 1, "the outbox head stays last");
    for k in &guarded {
        assert!(at(&lock) < at(k) && at(k) < at(&version) && at(k) < at(&outbox));
    }
    // the guard keys follow the NoWriterLock key, in declaration order
    let lock_at = at(&lock);
    assert_eq!(
        order[lock_at + 1..lock_at + 1 + guarded.len()],
        guarded[..],
        "{order:?}"
    );
    // held keys are never locked again
    let held: std::collections::HashMap<Vec<u8>, Option<Vec<u8>>> =
        guarded.iter().map(|k| (k.clone(), None)).collect();
    let again = ahead_order(vec![head.clone(), outbox.clone()], &[], d.keys(), &held);
    assert!(guarded.iter().all(|k| !again.contains(k)), "{again:?}");
    // declared after the lock request: returned to be checked now, with no key added
    d.mark_taken();
    assert!(d.declare(&ns, set, [0; 16]).unwrap().is_some());
    assert_eq!(d.keys(), guarded.as_slice());
    assert_eq!(
        d.take_sets().len(),
        1,
        "only the guard declared before is left for apply"
    );
}

/// (S3.5 key-on L2, nv-stx5's #2342 owner read) `LockedGuardReads` admits a point read only of its own namespace's
/// PolicyStripe `0x05` family: the NsPolicy and bucket stripes and the principal mirror rows (allow). Another
/// namespace's or tenant's stripe, another family of its own namespace, the bare prefix and a truncated key are
/// `MD_SCOPE_VIOLATION` before the store is asked (deny). Its range read (`scan`) refuses with no condition, so it has no
/// case here. The oracle is each record's own typed key builder, not the prefix the gate is built from.
#[test]
fn locked_guard_reads_admit_only_this_namespaces_policy_stripe_point_reads() {
    use nv_stx_metadata::authority::{
        OutboxPartitionHeadKey, PolicyStripeKey, PrincipalMirrorKey, StripeScope,
    };
    let s = scope(1, 2);
    let gate = ScopeGate::new(&s).unwrap();
    let (ns, header) = policy_guard_scope_of(&s).unwrap();
    assert_eq!(ns.tenant, TenantId::from_bytes([1; 16]).unwrap());
    assert_eq!(ns.namespace, NamespaceId::from_bytes([2; 16]).unwrap());
    let photos = BucketId::from_bytes([0x30; 16]).unwrap();
    let owner = PrincipalId::from_bytes([0x0F; 16]).unwrap();
    let stripe = |sc: &MetadataScope, of: StripeScope, n: u16| {
        PolicyStripeKey {
            scope: of,
            stripe: n,
        }
        .encode(sc)
        .unwrap()
    };
    for own in [
        stripe(&s, StripeScope::Namespace, 0),
        stripe(&s, StripeScope::Namespace, 7),
        stripe(&s, StripeScope::Bucket(photos), 0),
        PrincipalMirrorKey { principal: owner }.encode(&s).unwrap(),
    ] {
        assert_eq!(
            admit_guard_key(&header, &gate, &own).map_err(|e| e.code()),
            Ok(()),
            "{own:?}"
        );
    }
    let object = ObjectKey::from_wire_bytes(b"out/1").unwrap();
    let ns0 = stripe(&s, StripeScope::Namespace, 0);
    for foreign in [
        stripe(&scope(1, 3), StripeScope::Namespace, 0),
        stripe(&scope(9, 2), StripeScope::Bucket(photos), 0),
        PrincipalMirrorKey { principal: owner }
            .encode(&scope(1, 3))
            .unwrap(),
        ObjectHeadKey {
            bucket: photos,
            key: object,
        }
        .encode(&s)
        .unwrap(),
        OutboxPartitionHeadKey { partition: 0 }.encode(&s).unwrap(),
        header.clone(),
        header[..header.len() - 1].to_vec(),
        Vec::new(),
    ] {
        assert_eq!(
            admit_guard_key(&header, &gate, &foreign).map_err(|e| e.code()),
            Err(md::MD_SCOPE_VIOLATION),
            "{foreign:?} must be refused"
        );
    }
    assert!(ns0.starts_with(&header), "the prefix is the builder's");
}

/// (S3.5 key-on L1, nv-stx5's #2360 owner read) `apply`'s PolicyGuards check (`held_only`) answers only from the keys
/// its lock request locked: a held key, present or absent, is answered with the value locked (allow); a key not held is
/// `ERR_INTERNAL` before any store call, never a lock after the outbox head (deny). The declare-time path (`held_only`
/// off) answers a held key the same and leaves a key not held to its locking read.
#[test]
fn apply_time_guard_reads_answer_only_held_keys() {
    use nv_stx_metadata::authority::{PolicyStripeKey, PrincipalMirrorKey, StripeScope};
    let s = scope(1, 2);
    let ns0 = PolicyStripeKey {
        scope: StripeScope::Namespace,
        stripe: 0,
    }
    .encode(&s)
    .unwrap();
    let owner = PrincipalMirrorKey {
        principal: PrincipalId::from_bytes([0x0F; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    let unheld = PrincipalMirrorKey {
        principal: PrincipalId::from_bytes([0x10; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    let locked: std::collections::HashMap<Vec<u8>, Option<Vec<u8>>> = [
        (ns0.clone(), Some(b"stripe0".to_vec())),
        (owner.clone(), None),
    ]
    .into_iter()
    .collect();
    for held_only in [true, false] {
        assert_eq!(
            held_answer(&locked, &ns0, held_only).map_err(|e| e.code()),
            Ok(Some(Some(b"stripe0".to_vec())))
        );
        assert_eq!(
            held_answer(&locked, &owner, held_only).map_err(|e| e.code()),
            Ok(Some(None)),
            "a held absent key answers absent"
        );
    }
    assert_eq!(
        held_answer(&locked, &unheld, true).map_err(|e| e.code()),
        Err(err::ERR_INTERNAL),
        "apply never locks a key its lock request did not"
    );
    assert_eq!(
        held_answer(&locked, &unheld, false).map_err(|e| e.code()),
        Ok(None),
        "the declare-time path locks it"
    );
}

/// One write of a fenced transaction's set as the tests build it: key, put body (`None`: delete), expected absent.
type FencedSet = Vec<(Vec<u8>, Option<Vec<u8>>, bool)>;

/// S6.23 M6b-2: the write-set pieces of a withdraw-only batch, encoded by the same codecs CP-019's `queue` uses.
mod fenced_set {
    use super::*;
    use nv_stx_metadata::authority::OutboxPartitionHeadKey;
    use nv_stx_metadata::outbox::EventClass;
    use nv_stx_metadata::records::outbox::{OutboxPartitionHead, event_type};
    use nv_stx_metadata::records::publication::{MarkerOutcome, PublicationMarker};
    use nv_stx_types::id::OutboxEventId;

    pub(super) fn commit(n: u8) -> CommitId {
        CommitId::from_bytes([n; 16]).unwrap()
    }
    fn body<R: Record>(r: &R) -> Vec<u8> {
        let mut b = Vec::new();
        r.encode_body(&mut b).unwrap();
        b
    }
    fn object() -> (BucketId, ObjectKey) {
        (
            BucketId::from_bytes([0x0B; 16]).unwrap(),
            ObjectKey::from_wire_bytes(b"k").unwrap(),
        )
    }
    /// The marker of `c` with `outcome`, under `s`.
    pub(super) fn marker(s: &MetadataScope, c: u8, outcome: MarkerOutcome) -> (Vec<u8>, Vec<u8>) {
        let (b, k) = object();
        let m = MarkerPut::object_of(
            b,
            k,
            commit(c),
            PublicationMarker {
                outcome: outcome as i32,
                generation: generation(c).as_bytes().to_vec(),
                ..Default::default()
            },
        );
        (m.key().encode(s).unwrap(), body(m.body()))
    }
    /// The outbox event at `order` of `class` naming commit `c`.
    pub(super) fn event(
        s: &MetadataScope,
        order: u64,
        class: EventClass,
        c: u8,
    ) -> (Vec<u8>, Vec<u8>) {
        let id = OutboxEventId::from_bytes([0xE0 | u8::try_from(order).unwrap(); 16]).unwrap();
        let ev = OutboxEvent {
            id: id.as_bytes().to_vec(),
            r#type: event_type(class),
            time_ns: 1,
            partition: 0,
            commit_order: order,
            commit_id: commit(c).as_bytes().to_vec(),
            policy_generation: 4,
            trace_id: Vec::new(),
            data: vec![1],
            bytes_through: Some(order * 10),
        };
        let key = OutboxEventKey {
            partition: 0,
            commit_order: order,
            event: id,
        };
        (key.encode(s).unwrap(), body(&ev))
    }
    pub(super) fn head(s: &MetadataScope) -> (Vec<u8>, Vec<u8>) {
        let h = OutboxPartitionHead {
            next_order: 4,
            last_event_id: vec![0xE3; 16],
            bytes_emitted: Some(30),
        };
        (
            OutboxPartitionHeadKey { partition: 0 }.encode(s).unwrap(),
            body(&h),
        )
    }
    pub(super) fn object_head(s: &MetadataScope) -> (Vec<u8>, Vec<u8>) {
        let (bucket, key) = object();
        (
            ObjectHeadKey { bucket, key }.encode(s).unwrap(),
            body(&marker_head(1)),
        )
    }
}

/// S6.23 M6b-2 (the SEAM-05 owner's ruling of 16 November 2026): what a released process may still commit through its
/// membership fence, decided from the decoded write set. ALLOW: a withdraw-only batch (two `Abandoned` markers expected
/// absent, their `audit.required` records and a `gc.handoff` naming the batch's marker, the partition head). DENY, each
/// alone: an outbox-only batch (no marker); a marker without expected-absent; an event naming a commit no marker of the
/// set settles; a publication (a `Committed` marker with its head); a mixed set (a withdrawal plus a head write); a
/// `Committed` marker; a delete of any key; a write in another namespace (no widening); an event of another class.
/// The ALLOW over a real `withdraw_given_up_only` batch is storage's
/// `s623_m6b2_a_real_withdraw_only_batch_passes_the_fence_exemption`.
#[test]
fn s623_m6b2_the_fence_admits_only_a_withdraw_only_write_set() {
    use crate::fence_exemption::{FencedWrite, withdraw_only};
    use fenced_set::{event, head, marker, object_head};
    use nv_stx_metadata::outbox::EventClass::{AuditRequired, GcHandoff, ObjectCommitted};
    use nv_stx_metadata::records::publication::MarkerOutcome::{Abandoned, Committed};
    let s = scope(0x31, 0x32);
    let other = scope(0x33, 0x32);
    let put = |(k, v): (Vec<u8>, Vec<u8>), absent: bool| (k, Some(v), absent);
    let check = |set: &FencedSet| {
        withdraw_only(
            set.iter().map(|(k, v, a)| FencedWrite {
                key: k,
                put: v.as_deref(),
                absent: *a,
            }),
            ([0x31; 16], [0x32; 16]),
        )
    };
    let batch: FencedSet = vec![
        put(marker(&s, 0xC1, Abandoned), true),
        put(marker(&s, 0xC2, Abandoned), true),
        put(event(&s, 1, AuditRequired, 0xC1), true),
        put(event(&s, 2, AuditRequired, 0xC1), true),
        put(event(&s, 3, GcHandoff, 0xC1), true),
        put(head(&s), false),
    ];
    assert_eq!(check(&batch), Ok(2));
    let with = |f: &dyn Fn(&mut FencedSet)| {
        let mut b = batch.clone();
        f(&mut b);
        check(&b)
    };
    let deny: [(&str, Result<usize, &str>); 9] = [
        (
            "outbox-only",
            with(&|b| {
                b.retain(|(k, _, _)| {
                    *k != marker(&s, 0xC1, Abandoned).0 && *k != marker(&s, 0xC2, Abandoned).0
                })
            }),
        ),
        ("marker not expected absent", with(&|b| b[1].2 = false)),
        (
            "event naming a commit not in the set",
            with(&|b| b[3] = put(event(&s, 2, AuditRequired, 0xC9), true)),
        ),
        (
            "publication",
            check(&vec![
                put(marker(&s, 0xC1, Committed), true),
                put(object_head(&s), false),
                put(event(&s, 1, AuditRequired, 0xC1), true),
                put(head(&s), false),
            ]),
        ),
        ("mixed set", with(&|b| b.push(put(object_head(&s), false)))),
        (
            "Committed marker",
            with(&|b| b[0] = put(marker(&s, 0xC1, Committed), true)),
        ),
        ("delete", with(&|b| b[1].1 = None)),
        (
            "another namespace",
            with(&|b| b[1] = put(marker(&other, 0xC2, Abandoned), true)),
        ),
        (
            "another class",
            with(&|b| b[4] = put(event(&s, 3, ObjectCommitted, 0xC1), true)),
        ),
    ];
    let want = [
        "no Abandoned marker (an outbox-only batch)",
        "a marker not expected absent",
        "an outbox event naming a commit no marker of the set settles",
        "a marker that is not Abandoned (a publication)",
        "a write of another family",
        "a marker that is not Abandoned (a publication)",
        "a delete",
        "a write outside the transaction's namespace scope",
        "an outbox event of another class",
    ];
    for ((case, got), want) in deny.into_iter().zip(want) {
        assert_eq!(got, Err(want), "{case}");
    }
}

/// S6.23 M9-1 (the SEAM-03 owner's D3-c conditions; runs in product builds). Unfenced unchanged: with no membership
/// fence installed, a commit's write-set decision decodes nothing (the decision closure never runs). Strict exemption,
/// with a fence installed, over the decision `commit_many` takes ([`fence_write_set`] then
/// `TikvTxn::fenced_withdrawal` on the fence's refusal): DENY: a withdrawal mixed with a PUT of an ObjectHead stays
/// refused `MD_INSTANCE_FENCED` (the commit aborts, nothing written); ALLOW: the pure withdraw-only batch passes. Any
/// other error is never admitted.
#[test]
fn s623_m9_1_unfenced_commits_decode_nothing_and_the_exemption_is_strict() {
    use crate::fence_exemption::{FencedWrite, withdraw_only};
    use fenced_set::{event, head, marker, object_head};
    use nv_stx_metadata::outbox::EventClass::{AuditRequired, GcHandoff};
    use nv_stx_metadata::records::publication::MarkerOutcome::Abandoned;
    use std::sync::atomic::AtomicUsize;
    let s = scope(0x31, 0x32);
    let put = |(k, v): (Vec<u8>, Vec<u8>), absent: bool| (k, Some(v), absent);
    let decoded = AtomicUsize::new(0);
    let decide = |set: &FencedSet| {
        decoded.fetch_add(1, Ordering::Relaxed);
        withdraw_only(
            set.iter().map(|(k, v, a)| FencedWrite {
                key: k,
                put: v.as_deref(),
                absent: *a,
            }),
            ([0x31; 16], [0x32; 16]),
        )
    };
    let pure: FencedSet = vec![
        put(marker(&s, 0xC1, Abandoned), true),
        put(event(&s, 1, AuditRequired, 0xC1), true),
        put(event(&s, 2, GcHandoff, 0xC1), true),
        put(head(&s), false),
    ];
    let mut mixed = pure.clone();
    mixed.push(put(object_head(&s), false));
    let fenced = NvStxError::builder(md::MD_INSTANCE_FENCED).build();
    // unfenced: no decode of either set, and nothing the fence could admit
    for set in [&pure, &mixed] {
        assert!(fence_write_set(false, || decide(set)).is_err());
    }
    assert_eq!(
        decoded.load(Ordering::Relaxed),
        0,
        "an unfenced commit decoded its write set"
    );
    // fenced: DENY the mixed set, ALLOW the pure withdrawal
    let d = fence_write_set(true, || decide(&mixed));
    assert_eq!(d, Err("a write of another family"));
    assert!(
        !TikvTxn::fenced_withdrawal(&fenced, d),
        "mixed withdraw + PUT admitted"
    );
    let d = fence_write_set(true, || decide(&pure));
    assert_eq!(d, Ok(1));
    assert!(
        TikvTxn::fenced_withdrawal(&fenced, d),
        "pure withdrawal refused"
    );
    assert_eq!(decoded.load(Ordering::Relaxed), 2);
    // only MD_INSTANCE_FENCED is ever exempted
    let other = NvStxError::builder(md::MD_CONFLICT).build();
    assert!(!TikvTxn::fenced_withdrawal(&other, Ok(1)));
}

/// S6.23 MAJOR-B (nv-stx5's yes of 18 November 2026, item 2), the narrow exemption over the decision `commit_many`
/// takes for a `HeldKeyMarker` scope (`marker_only` then `TikvTxn::fenced_markers` on the fence's refusal). DENY: a
/// fenced process's marker set mixed with an ObjectHead put, or a marker naming another node or instance, is never
/// admitted (the commit aborts `MD_SCOPE_VIOLATION`, nothing written); no decision (any other scope) is never admitted;
/// another error is never exempted. ALLOW: its own markers pass the fence.
#[test]
fn s623_majb_a_fenced_process_commits_only_its_own_markers() {
    use crate::held_marker::{MarkerWrite, marker_only};
    use fenced_set::object_head;
    use nv_stx_metadata::authority::{HeldKeyMarkerKey, RecordKey as _};
    use nv_stx_metadata::records::held_key_marker::HeldKeyMarker;
    use nv_stx_metadata::records::publication::encode_body;
    let s = scope(0x31, 0x32);
    let (node, instance) = ([0x51; 16], [0x52; 16]);
    let row = |key: &[u8], node: [u8; 16], instance: [u8; 16]| {
        let k = HeldKeyMarkerKey {
            bucket: BucketId::from_bytes([3; 16]).unwrap(),
            key: ObjectKey::from_wire_bytes(key).unwrap(),
        }
        .encode(&s)
        .unwrap();
        let v = encode_body(&HeldKeyMarker {
            bucket: vec![3; 16],
            key: key.to_vec(),
            node: node.to_vec(),
            instance: instance.to_vec(),
            generation: 1,
            carrier: Vec::new(),
            at_tso: 9,
        })
        .unwrap();
        (k, v)
    };
    let decide = |set: &[(Vec<u8>, Vec<u8>)]| {
        marker_only(
            set.iter().map(|(k, v)| MarkerWrite {
                key: k,
                put: Some(v),
            }),
            ([0x31; 16], [0x32; 16]),
            Some(node),
            Some(instance),
        )
        .ok()
    };
    let fenced = NvStxError::builder(md::MD_INSTANCE_FENCED).build();
    let own = vec![row(b"a", node, instance), row(b"b", node, instance)];
    // ALLOW
    assert!(
        TikvTxn::fenced_markers(&fenced, decide(&own)),
        "own markers refused"
    );
    // DENY: mixed with an ObjectHead put, another node's or instance's marker
    let mut mixed = own.clone();
    mixed.push(object_head(&s));
    assert_eq!(decide(&mixed), None);
    assert!(!TikvTxn::fenced_markers(&fenced, decide(&mixed)));
    for bad in [row(b"c", [0x53; 16], instance), row(b"c", node, [0x54; 16])] {
        let mut set = own.clone();
        set.push(bad);
        assert_eq!(decide(&set), None, "a foreign marker passed");
        assert!(!TikvTxn::fenced_markers(&fenced, decide(&set)));
    }
    // DENY: no decision (another scope), another error
    assert!(!TikvTxn::fenced_markers(&fenced, None));
    let other = NvStxError::builder(md::MD_CONFLICT).build();
    assert!(!TikvTxn::fenced_markers(&other, Some(2)));
}

/// S6.23 M6b-2 fixtures: the record with Y Fenced (released by X at epoch 4) or Joining, Y's fenced lease row, and the
/// encoded `top.membership.changed` rows.
mod rejoin_fixture {
    use super::*;
    use nv_stx_metadata::records::cluster_membership::{
        ClusterMembership, Member, released_record,
    };
    pub(super) const X: [u8; 16] = [0x58; 16];
    pub(super) const Y: [u8; 16] = [0x59; 16];

    pub(super) fn ids(n: u8) -> crate::membership_audit::ReleaseAuditIds {
        crate::membership_audit::ReleaseAuditIds {
            event_id: nv_stx_types::id::AuditEventId::from_bytes([n; 16]).unwrap(),
            occurred_ns: 1_793_000_000_000_000_000,
        }
    }
    /// The record (encoded at revision 9) with Y Fenced when `fenced`, else Joining.
    pub(super) fn record(fenced: bool) -> Vec<u8> {
        let joining = |n: [u8; 16], g: u64| Member {
            node: n.to_vec(),
            state: MemberState::Joining as i32,
            instance_generation: g,
            protocol: 1,
            fenced_at_generation: 0,
            windowless_acks: false,
            pending_buckets: Vec::new(),
            pending_all: false,
        };
        let rec = ClusterMembership {
            cluster_epoch: 3,
            protocol_floor: 1,
            created_on_empty: true,
            members: vec![joining(X, 1), joining(Y, 4)],
        };
        let rec = if fenced {
            released_record(&rec, &Y, 4).unwrap()
        } else {
            rec
        };
        encode_cluster_membership(&cluster_membership_key().unwrap(), &rec, 9).unwrap()
    }
    /// Y's lease row at generation 4, fenced by its release (revision 6).
    pub(super) fn lease() -> Vec<u8> {
        let row = MemberLease {
            node: Y.to_vec(),
            instance: vec![0xA1; 16],
            generation: 4,
            renew_seq: 3,
            ttl_ms: 20_000,
            renew_ms: 5_000,
            fenced_at_generation: 4,
        };
        encode_member_lease(&member_lease_key(&Y).unwrap(), &row, 6).unwrap()
    }
    /// The PROVISIONAL record of `victim`'s release by `by` at `epoch`.
    pub(super) fn provisional(by: &[u8; 16], victim: &[u8; 16], epoch: u64, n: u8) -> Vec<u8> {
        crate::membership_audit::release_event(
            &crate::membership_audit::ReleaseFacts {
                writer: by,
                victim,
                cluster_epoch: epoch,
                pending_buckets: 2,
                release_tso: 100 + epoch,
            },
            &ids(n),
        )
        .unwrap()
    }
}

/// S6.23 M6b-2 (nv-stx3's SEAM-18 rulings of 16 November 2026): `rejoin_final_apply`, the pure half of
/// `rejoin_member_with_final`. ALLOW: Y, Fenced by X's release at epoch 4 whose PROVISIONAL is seq 1, rejoins at
/// generation 5 and writes exactly one FINAL at seq 2 (the head to 3) in the same write set: the release's epoch, TSO,
/// N and releaser repeated, the four counts its replay found (S6.23 XO design B: `late_published`, `superseded`,
/// `dropped`, `held_unresolved`, each as given), action 112, written by Y
/// itself; over a later release (a FINAL for epoch 4 and a new PROVISIONAL at epoch 6) the FINAL is epoch 6's. DENY: a
/// second FINAL for the same (member, epoch) is refused and writes nothing; no PROVISIONAL for Y (none at all, or
/// another member's only) refuses the rejoin whole `ERR_FAILED_PREREQUISITE`; an entry that is not Fenced answers
/// `Fenced` and writes nothing.
#[test]
fn s623_m6b2_a_rejoin_writes_one_final_over_its_provisional_or_nothing() {
    use nv_stx_metadata::records::admin_audit::AdminAuditHead;
    use nv_stx_metadata::records::infra_audit::{
        decode_infra_audit_event, encode_infra_audit_head, infra_audit_event_key,
        infra_audit_head_key,
    };
    use nv_stx_telemetry::audit::proto::{
        TopMembershipStatus, audit_details::Details, audit_source::Source,
    };
    use rejoin_fixture::{X, Y, ids, lease, provisional, record};
    let rkey = cluster_membership_key().unwrap();
    let lkey = member_lease_key(&Y).unwrap();
    let hkey = infra_audit_head_key(0).unwrap();
    let ids9 = ids(0xB9);
    let rejoin = Rejoin {
        node: &Y,
        instance: &[0xA2; 16],
        ttl_ms: 20_000,
        renew_ms: 5_000,
        // S6.23 (XO design B): the FINAL carries the replay's four counts, each as given
        counts: crate::membership_audit::FinalCounts {
            late_published: 7,
            superseded: 2,
            dropped: 3,
            held_unresolved: 1,
        },
        ids: &ids9,
    };
    let run = |fenced: bool, rows: &[(u64, Vec<u8>)]| {
        let next = rows.len() as u64 + 1;
        let head = (next > 1).then(|| {
            encode_infra_audit_head(&hkey, &AdminAuditHead { next_seq: next }, next - 1).unwrap()
        });
        let (rval, lval) = (record(fenced), lease());
        rejoin_final_apply(
            (&rkey, Some(&rval)),
            (&lkey, Some(&lval)),
            rows,
            (&hkey, head.as_deref(), false, 0),
            &rejoin,
        )
    };
    let final_of = |writes: &[(Vec<u8>, Vec<u8>)], seq: u64| {
        let ekey = infra_audit_event_key(0, seq).unwrap();
        let (_, v) = writes
            .iter()
            .find(|(k, _)| *k == ekey)
            .expect("the FINAL row");
        let bytes = decode_infra_audit_event(&ekey, v).unwrap().0.into_bytes();
        let d = nv_stx_telemetry::audit::decode(&bytes).unwrap();
        let ev = d.event().clone();
        let Some(Details::TopMembershipChanged(m)) =
            ev.details.as_ref().and_then(|x| x.details.clone())
        else {
            panic!("not top.membership.changed");
        };
        (ev, m, bytes)
    };
    // ALLOW: one FINAL at seq 2 with the lease write
    let rows = vec![(1, provisional(&X, &Y, 4, 0xB1))];
    let (cas, seq, writes) = run(true, &rows).unwrap();
    assert!(
        matches!(cas, MemberLeaseCas::Written { ref row, .. } if row.generation == 5 && row.fenced_at_generation == 0)
    );
    assert_eq!(seq, Some(2));
    assert_eq!(writes.len(), 3, "the lease row, one FINAL and the head");
    assert!(writes.iter().any(|(k, _)| *k == lkey));
    let (ev, m, bytes) = final_of(&writes, 2);
    assert_eq!(
        (
            m.member.as_slice(),
            m.status,
            m.cluster_epoch,
            m.release_tso,
            m.pending_buckets
        ),
        (Y.as_slice(), TopMembershipStatus::Final as i32, 4, 104, 2)
    );
    assert_eq!(
        (
            m.late_published,
            m.superseded,
            m.dropped,
            m.held_unresolved,
            m.released_by.as_slice()
        ),
        (7, 2, 3, 1, X.as_slice())
    );
    assert_eq!(
        ev.action,
        crate::membership_audit::ACTION_MEMBERSHIP_RECONCILE
    );
    assert!(
        matches!(ev.source.and_then(|s| s.source), Some(Source::Live(l)) if l.node_id == Y.to_vec())
    );
    // ALLOW: a later release of Y gets its own FINAL (once per pair, not once per member)
    let later = vec![
        rows[0].clone(),
        (2, bytes.clone()),
        (3, provisional(&X, &Y, 6, 0xB3)),
    ];
    let (_, seq, writes) = run(true, &later).unwrap();
    assert_eq!(seq, Some(4));
    assert_eq!(final_of(&writes, 4).1.cluster_epoch, 6);
    // DENY: a second FINAL for (Y, 4) is refused and writes nothing
    let twice = vec![rows[0].clone(), (2, bytes)];
    assert_eq!(
        run(true, &twice).map_err(|e| e.code()).err(),
        Some(err::ERR_FAILED_PREREQUISITE)
    );
    // DENY: no PROVISIONAL for Y (none, or only X's) refuses the rejoin whole
    for rows in [vec![], vec![(1, provisional(&Y, &X, 4, 0xB4))]] {
        assert_eq!(
            run(true, &rows).map_err(|e| e.code()).err(),
            Some(err::ERR_FAILED_PREREQUISITE)
        );
    }
    // DENY: an entry that is not Fenced writes nothing
    let (cas, seq, writes) = run(false, &rows).unwrap();
    assert_eq!((cas, seq, writes.len()), (MemberLeaseCas::Fenced, None, 0));
}

/// q162 C1, CP-019's `add_pending_bucket` rule over the record read locked (`pending_bucket_apply`). ALLOW: X adds a
/// bucket to its own flagged entry at the revision it read (the next revision written, X's list sorted, Y's entry and
/// every cluster-wide field byte-equal); a listed bucket writes nothing (`Listed`); the 257th is `AllPending`. DENY: a
/// stale or absent revision is `Changed` with nothing written; a writer with no entry, an unflagged or Fenced entry, a
/// floor-2 record or a zero bucket is `MD_SCOPE_VIOLATION`, nothing written; a stored value that does not decode is
/// refused, never overwritten. The renew race (SEAM-11 co-owner condition): Y's own write from the record before X's
/// add is `MD_CONFLICT`, and Y's write over the record after it that drops X's bucket is `MD_SCOPE_VIOLATION`.
#[test]
fn q162_c1_membership_add_pending_bucket_is_own_entry_insert_only_at_the_revision() {
    use nv_stx_metadata::records::cluster_membership::{
        ClusterMembership, Member, PENDING_BUCKETS_MAX,
    };
    const X: [u8; 16] = [0x58; 16];
    const Y: [u8; 16] = [0x59; 16];
    const Z: [u8; 16] = [0x5A; 16];
    let flagged = |n: [u8; 16], buckets: Vec<Vec<u8>>| Member {
        node: n.to_vec(),
        state: MemberState::Active as i32,
        instance_generation: 2,
        protocol: 3,
        fenced_at_generation: 0,
        windowless_acks: true,
        pending_buckets: buckets,
        pending_all: false,
    };
    let rec = |floor: u32, x: Member| ClusterMembership {
        cluster_epoch: 4,
        protocol_floor: floor,
        created_on_empty: false,
        members: vec![x, flagged(Y, vec![vec![0x05; 16]])],
    };
    let rkey = cluster_membership_key().unwrap();
    let stored = |r: &ClusterMembership| encode_cluster_membership(&rkey, r, 7).unwrap();
    let base = rec(3, flagged(X, vec![vec![0x09; 16]]));
    let v = stored(&base);
    // ALLOW: an add at the revision read
    let (out, value) = pending_bucket_apply(&rkey, Some(&v), &X, &[0x03; 16], 7).unwrap();
    assert_eq!(out, PendingAddOutcome::Added { revision: 8 });
    let (after, rev) = decode_cluster_membership(&rkey, &value.unwrap()).unwrap();
    assert_eq!(rev, 8);
    assert_eq!(
        after.members[0].pending_buckets,
        vec![vec![0x03; 16], vec![0x09; 16]]
    );
    assert_eq!(after.members[1], base.members[1], "Y's entry moved");
    assert_eq!(
        (
            after.cluster_epoch,
            after.protocol_floor,
            after.created_on_empty
        ),
        (4, 3, false)
    );
    // a listed bucket writes nothing
    assert_eq!(
        pending_bucket_apply(&rkey, Some(&v), &X, &[0x09; 16], 7).unwrap(),
        (PendingAddOutcome::Listed, None)
    );
    // the 257th bucket: pending_all
    let full: Vec<Vec<u8>> = (0..PENDING_BUCKETS_MAX)
        .map(|i| {
            let mut b = [1u8; 16];
            b[..8].copy_from_slice(&(i as u64).to_be_bytes());
            b.to_vec()
        })
        .collect();
    let vf = stored(&rec(3, flagged(X, full)));
    let (out, value) = pending_bucket_apply(&rkey, Some(&vf), &X, &[0xEE; 16], 7).unwrap();
    assert_eq!(out, PendingAddOutcome::AllPending { revision: 8 });
    let (over, _) = decode_cluster_membership(&rkey, &value.unwrap()).unwrap();
    assert!(over.members[0].pending_all && over.members[0].pending_buckets.is_empty());
    // DENY: a stale or absent revision
    for (stored_v, expected) in [(Some(v.as_slice()), 6), (None, 7)] {
        assert_eq!(
            pending_bucket_apply(&rkey, stored_v, &X, &[0x03; 16], expected).unwrap(),
            (PendingAddOutcome::Changed, None)
        );
    }
    // DENY: not an own flagged entry at floor 3
    let mut unflagged = flagged(X, Vec::new());
    unflagged.windowless_acks = false;
    let fenced = Member {
        state: MemberState::Fenced as i32,
        fenced_at_generation: 2,
        ..flagged(X, Vec::new())
    };
    let floor2 = ClusterMembership {
        members: vec![flagged(X, Vec::new()), flagged(Y, Vec::new())],
        ..rec(2, flagged(X, Vec::new()))
    };
    for (what, value, writer, b) in [
        ("no entry", v.clone(), Z, [0x03; 16]),
        ("unflagged", stored(&rec(3, unflagged)), X, [0x03; 16]),
        ("Fenced", stored(&rec(3, fenced)), X, [0x03; 16]),
        ("floor 2", stored(&floor2), X, [0x03; 16]),
        ("zero bucket", v.clone(), X, [0; 16]),
    ] {
        let e = pending_bucket_apply(&rkey, Some(&value), &writer, &b, 7).unwrap_err();
        assert_eq!(code(&e), md::MD_SCOPE_VIOLATION, "{what}");
    }
    // DENY: a stored value that does not decode
    assert!(pending_bucket_apply(&rkey, Some(&[0xFF; 8]), &X, &[0x03; 16], 7).is_err());
    // the renew race: Y's write from before X's add conflicts; Y's write dropping X's bucket is refused
    let v8 = encode_cluster_membership(&rkey, &after, 8).unwrap();
    let mut y_renew = base.clone();
    y_renew.members[1].instance_generation = 3;
    let e = cluster_membership_apply(&rkey, Some(&v8), &Y, Some(7), &y_renew).unwrap_err();
    assert_eq!(code(&e), md::MD_CONFLICT);
    let e = cluster_membership_apply(&rkey, Some(&v8), &Y, Some(8), &y_renew).unwrap_err();
    assert_eq!(code(&e), md::MD_SCOPE_VIOLATION);
    // ALLOW: Y's own write over the record after the add keeps X's bucket
    let mut y_ok = after.clone();
    y_ok.members[1].instance_generation = 3;
    let (_, v9) = cluster_membership_apply(&rkey, Some(&v8), &Y, Some(8), &y_ok).unwrap();
    let (kept, _) = decode_cluster_membership(&rkey, &v9).unwrap();
    assert_eq!(
        kept.members[0].pending_buckets,
        after.members[0].pending_buckets
    );
}

/// S4.20 P3 prerequisite (INV-MD-05): under a provider's `ProviderOwnedRecords` scope, a system-scope BillingSystem
/// `0x1F` value carries the all-zero owner its `01 20 00` key requires (DENY: never the scope's tenant), and a
/// tenant-scope Invoice `0x1C` value keeps the scope's tenant with no namespace (PRESERVE).
#[test]
fn p3_a_system_scope_provider_row_is_owned_by_no_tenant() {
    use nv_stx_metadata::records::provider_owned::ProviderOwnedBody;
    let t = nv_stx_types::id::TenantId::from_bytes([0x7E; 16]).unwrap();
    let s = MetadataScope::for_test_provider_owned_records(
        nv_stx_types::NamespaceScope {
            tenant: t,
            namespace: nv_stx_types::id::NamespaceId::from_bytes([0x4A; 16]).unwrap(),
        },
        nv_stx_types::id::CommitId::from_bytes([0x47; 16]).unwrap(),
        "cp023.metering",
        &[0x1C, 0x1F],
        Deadline::after(Instant::now(), Duration::from_secs(5)),
    )
    .unwrap();
    let counter = header_of::<ProviderOwnedBody<0x1F, 0x1909>>(&s).unwrap();
    assert_eq!(
        (counter.owner_tenant, counter.owner_namespace),
        ([0; 16], [0; 16])
    );
    let invoice = header_of::<ProviderOwnedBody<0x1C, 0x1908>>(&s).unwrap();
    assert_eq!(
        (invoice.owner_tenant, invoice.owner_namespace),
        ([0x7E; 16], [0; 16])
    );
}
