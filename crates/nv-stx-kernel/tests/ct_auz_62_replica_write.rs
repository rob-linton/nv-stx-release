//! SEAM-14 CT-AUZ-62, kind 6 `ReplicaWrite` (S4.32 slice S2): the peer-stage token minted through
//! `nv_stx_auth::capability::mint_replica_write` and verified with `verify_replica_write`, both halves. DENY: a token
//! for another namespace, node, allocation, commit or placement generation, a record it does not name, a stale
//! placement generation (step 6), another kind presented as kind 6 and kind 6 presented to the object verifier. ALLOW:
//! the stage the token was minted for, and a subset of its records. Lives in nv-stx-kernel because only the kernel
//! enables `nv-stx-auth/mint` (SEAM-01 [mint] "*/mint").
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_auth::capability::{
    CapHeader, HolderBinding, HolderContext, Refusal, ReplicaAllocation, ReplicaWriteBinding,
    ReplicaWriteBodyClaim, ReplicaWriteCurrencyCheck, ReplicaWriteMintRequest,
    ReplicaWriteRequestFacts, SeenTable, SessionCapKey, TARGET_CHOSEN_WIRE, WriterLockBinding,
    WriterLockMintRequest, device_context_digest, mint_replica_write, mint_writer_lock,
    verify_replica_write,
};
use nv_stx_auth::error::AuthError;
use nv_stx_types::context::{AdmissionRef, OperationCode};
use nv_stx_types::generation::{
    AdmissionGeneration, InstanceGeneration, PlacementGeneration, PolicyGeneration,
};
use nv_stx_types::id::{AllocationId, CommitId, IdKind, RecordId, ScopedCapabilityId, TypedId};

/// The allocation field of byte `n`: 0 is the target-chosen marker (S4.32 S5 part 3), any other a named allocation.
fn alloc(n: u8) -> ReplicaAllocation {
    if n == 0 {
        ReplicaAllocation::TargetChosen
    } else {
        ReplicaAllocation::Named(tid::<_>(n))
    }
}
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::topology::{InstanceRef, ServiceInstanceRef, ServiceRole};

fn tid<K: IdKind>(n: u8) -> TypedId<K> {
    let mut b = [0u8; 16];
    b[15] = n;
    TypedId::from_bytes(b).unwrap()
}

fn scope(ns: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: tid::<_>(1),
        namespace: tid::<_>(ns),
    }
}

fn target(node: u8) -> ServiceInstanceRef {
    ServiceInstanceRef {
        node: tid::<_>(node),
        role: ServiceRole::Storage,
    }
}

fn pg(n: u64) -> PlacementGeneration {
    PlacementGeneration::new(n).unwrap()
}

fn records(ns: &[u8]) -> Vec<RecordId> {
    ns.iter().map(|n| tid::<_>(*n)).collect()
}

fn binding() -> ReplicaWriteBinding {
    ReplicaWriteBinding {
        scope: scope(2),
        commit_id: tid::<_>(0x30),
        allocation: alloc(0xA1),
        target: target(5),
        placement: pg(7),
        record_ids: records(&[0x61, 0x62, 0x63]),
    }
}

fn device() -> [u8; 16] {
    device_context_digest(&tid::<_>(5), &tid::<_>(6), &[7u8; 32])
}

fn instance() -> InstanceRef {
    InstanceRef {
        id: tid::<_>(40),
        generation: InstanceGeneration::new(3).unwrap(),
    }
}

fn key() -> SessionCapKey {
    SessionCapKey::new(77, [0x5A; 32])
}

fn admission() -> AdmissionRef {
    AdmissionRef {
        admission: tid::<_>(10),
        generation: AdmissionGeneration::new(2).unwrap(),
        service: target(5),
    }
}

fn mint(b: &ReplicaWriteBinding) -> Result<Vec<u8>, AuthError> {
    mint_replica_write(
        &ReplicaWriteMintRequest {
            capability_id: tid::<_>(99),
            issuer: InstanceRef {
                id: tid::<_>(41),
                generation: InstanceGeneration::new(1).unwrap(),
            },
            holder: HolderBinding {
                instance: instance(),
                device_context_digest: device(),
            },
            issued_at_ms: 0,
            ttl_ms: 30_000,
            binding: b,
            admission: admission(),
        },
        &key(),
    )
}

/// The target's current placement generation (step 6).
struct Target {
    placement: u64,
}

impl ReplicaWriteCurrencyCheck for Target {
    fn is_current(&self, _: &CapHeader, body: &ReplicaWriteBodyClaim) -> Result<bool, AuthError> {
        Ok(body.binding.placement.get() == self.placement)
    }
    fn is_revoked(&self, _: &ScopedCapabilityId) -> Result<bool, AuthError> {
        Ok(false)
    }
}

/// The stage the target presents.
struct Stage {
    ns: u8,
    commit: u8,
    allocation: u8,
    node: u8,
    placement: u64,
    records: Vec<u8>,
}

impl Stage {
    fn ok() -> Self {
        Self {
            ns: 2,
            commit: 0x30,
            allocation: 0xA1,
            node: 5,
            placement: 7,
            records: vec![0x61, 0x62, 0x63],
        }
    }
}

fn check(t: &[u8], s: &Stage, current_placement: u64) -> Result<ReplicaWriteBodyClaim, Refusal> {
    let key = key();
    let mut seen = SeenTable::new(8);
    let commit: CommitId = tid::<_>(s.commit);
    let allocation = alloc(s.allocation);
    let ids = records(&s.records);
    verify_replica_write(
        t,
        &HolderContext {
            key: &key,
            instance: instance(),
            device_context_digest: device(),
            now_ns: 1_000,
            trusted_now_ms: None,
        },
        &ReplicaWriteRequestFacts {
            scope: &scope(s.ns),
            commit_id: &commit,
            allocation: &allocation,
            target: &target(s.node),
            placement: pg(s.placement),
            record_ids: &ids,
        },
        &Target {
            placement: current_placement,
        },
        &mut seen,
    )
    .map(|v| v.body().clone())
}

fn invalid() -> Refusal {
    Refusal {
        error: AuthError::CapabilityInvalid,
        security_event: false,
    }
}

#[test]
fn ct_auz_62_replica_write_allow_the_stage_it_was_minted_for() {
    let t = mint(&binding()).unwrap();
    let body = check(&t, &Stage::ok(), 7).unwrap();
    assert_eq!(body.binding, binding());
    // PRESERVE: a subset of its records (a stage split over two requests)
    let s = Stage {
        records: vec![0x62],
        ..Stage::ok()
    };
    assert!(check(&t, &s, 7).is_ok());
}

#[test]
fn ct_auz_62_replica_write_deny_another_namespace_node_allocation_or_commit() {
    let t = mint(&binding()).unwrap();
    let cases: Vec<(&str, Stage)> = vec![
        (
            "another namespace",
            Stage {
                ns: 3,
                ..Stage::ok()
            },
        ),
        (
            "another node",
            Stage {
                node: 6,
                ..Stage::ok()
            },
        ),
        (
            "another allocation",
            Stage {
                allocation: 0xA2,
                ..Stage::ok()
            },
        ),
        (
            "another commit",
            Stage {
                commit: 0x31,
                ..Stage::ok()
            },
        ),
        (
            "another placement generation named by the stage",
            Stage {
                placement: 8,
                ..Stage::ok()
            },
        ),
        (
            "a record the token does not name",
            Stage {
                records: vec![0x61, 0x64],
                ..Stage::ok()
            },
        ),
        (
            "no record",
            Stage {
                records: vec![],
                ..Stage::ok()
            },
        ),
    ];
    for (what, s) in cases {
        assert_eq!(check(&t, &s, 7).unwrap_err(), invalid(), "{what}");
    }
}

/// S4.32 S5 part 3 (the SEAM-08 co-owner nv-stx8's ruling (a), condition 1): the target-chosen marker is EXPLICIT in
/// both the token and the stage and must be equal, never a wildcard either way. ALLOW: a marker token for a marker
/// stage; its binding round-trips as the marker (16 zero bytes on the wire). DENY: a marker stage under a token naming
/// an allocation, and a stage naming an allocation under a marker token. PRESERVE: a named token still stages only its
/// own allocation, and its token bytes are those of v1 (the allocation's own 16 bytes).
#[test]
fn ct_auz_62_replica_write_the_target_chosen_marker_is_never_a_wildcard() {
    let marker = ReplicaWriteBinding {
        allocation: ReplicaAllocation::TargetChosen,
        ..binding()
    };
    let mt = mint(&marker).unwrap();
    let body = check(
        &mt,
        &Stage {
            allocation: 0,
            ..Stage::ok()
        },
        7,
    )
    .expect("marker == marker");
    assert_eq!(body.binding.allocation, ReplicaAllocation::TargetChosen);
    assert_eq!(
        ReplicaAllocation::TargetChosen.to_wire(),
        TARGET_CHOSEN_WIRE
    );
    assert_eq!(
        ReplicaAllocation::from_wire([0; 16]),
        ReplicaAllocation::TargetChosen
    );
    // DENY: a named allocation's stage under the marker token
    assert_eq!(
        check(&mt, &Stage::ok(), 7).unwrap_err(),
        invalid(),
        "a named stage under a marker token"
    );
    // DENY: the marker's stage under a named token
    let nt = mint(&binding()).unwrap();
    assert_eq!(
        check(
            &nt,
            &Stage {
                allocation: 0,
                ..Stage::ok()
            },
            7
        )
        .unwrap_err(),
        invalid(),
        "a marker stage under a named token"
    );
    // PRESERVE: the named path, and its bytes: the two tokens differ only in the allocation's 16 bytes
    assert!(check(&nt, &Stage::ok(), 7).is_ok());
    assert_eq!(mt.len(), nt.len());
    let named = alloc(0xA1).to_wire();
    let at = nt
        .windows(16)
        .position(|w| w == named)
        .expect("the named allocation's own bytes in the token");
    assert_eq!(
        &mt[at..at + 16],
        &TARGET_CHOSEN_WIRE,
        "the marker at the same offset"
    );
    assert_eq!(
        nt[..at],
        mt[..at],
        "the bytes before the field are the same (the MAC tag after it differs)"
    );
}

#[test]
fn ct_auz_62_replica_write_deny_an_expired_placement_generation() {
    // the coordinator's token and stage name generation 7; the target has moved to 8: step 6 refuses it as stale
    let t = mint(&binding()).unwrap();
    assert_eq!(
        check(&t, &Stage::ok(), 8).unwrap_err(),
        Refusal {
            error: AuthError::StaleGeneration,
            security_event: false
        }
    );
}

#[test]
fn ct_auz_62_replica_write_deny_malformed_bindings_at_mint() {
    // DENY: an lb target, an empty record set, an unsorted or repeated record set, more than 128 records
    let lb = ReplicaWriteBinding {
        target: ServiceInstanceRef {
            node: tid::<_>(5),
            role: ServiceRole::Lb,
        },
        ..binding()
    };
    let empty = ReplicaWriteBinding {
        record_ids: vec![],
        ..binding()
    };
    let unsorted = ReplicaWriteBinding {
        record_ids: records(&[0x62, 0x61]),
        ..binding()
    };
    let repeated = ReplicaWriteBinding {
        record_ids: records(&[0x61, 0x61]),
        ..binding()
    };
    let many = ReplicaWriteBinding {
        record_ids: (1..=129u16)
            .map(|n| {
                let mut b = [0u8; 16];
                b[14..].copy_from_slice(&n.to_be_bytes());
                TypedId::from_bytes(b).unwrap()
            })
            .collect(),
        ..binding()
    };
    for (what, b) in [
        ("lb target", lb),
        ("empty", empty),
        ("unsorted", unsorted),
        ("repeated", repeated),
        ("129 records", many),
    ] {
        assert_eq!(
            mint(&b).unwrap_err(),
            AuthError::CapabilityInvalid,
            "{what}"
        );
    }
}

#[test]
fn ct_auz_62_replica_write_deny_kind_confusion() {
    // DENY: a WriterLock token presented as a peer stage is refused at step 1
    let lock = mint_writer_lock(
        &WriterLockMintRequest {
            capability_id: tid::<_>(98),
            issuer: InstanceRef {
                id: tid::<_>(41),
                generation: InstanceGeneration::new(1).unwrap(),
            },
            holder: HolderBinding {
                instance: instance(),
                device_context_digest: device(),
            },
            issued_at_ms: 0,
            ttl_ms: 30_000,
            binding: &WriterLockBinding {
                scope: scope(2),
                bucket: tid::<_>(3),
                key: b"k".to_vec(),
                operation: OperationCode(58),
                token_fp: None,
                expected_fencing_counter: None,
                worker: target(5),
                policy: PolicyGeneration::new(9).unwrap(),
            },
            principal: tid::<_>(8),
            guard_digest: [0x11; 16],
            admission: admission(),
        },
        &key(),
    )
    .unwrap();
    assert_eq!(check(&lock, &Stage::ok(), 7).unwrap_err(), invalid());
    // DENY: a kind 6 token under another session's key (step 2)
    let t = mint(&binding()).unwrap();
    let other = SessionCapKey::new(77, [0x5B; 32]);
    let mut seen = SeenTable::new(8);
    let ids = records(&[0x61]);
    let refused = verify_replica_write(
        &t,
        &HolderContext {
            key: &other,
            instance: instance(),
            device_context_digest: device(),
            now_ns: 1_000,
            trusted_now_ms: None,
        },
        &ReplicaWriteRequestFacts {
            scope: &scope(2),
            commit_id: &tid::<_>(0x30),
            allocation: &tid::<_>(0xA1),
            target: &target(5),
            placement: pg(7),
            record_ids: &ids,
        },
        &Target { placement: 7 },
        &mut seen,
    );
    assert_eq!(refused.unwrap_err(), invalid());
}
