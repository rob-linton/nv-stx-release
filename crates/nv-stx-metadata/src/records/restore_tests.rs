//! S4.18 T4-1b: RestoreRecord `0x034F` and RestoreHead `0x0350`. ALLOW: a Planned, a Failed and an Aborted record and a
//! head with and without an open restore round-trip through the record codec byte for byte. DENY: each v1 rule refused
//! by `encode_body` (and so by every writer). Self-key: a record naming another restore, or a head under another
//! namespace's id, is not the key it is stored under.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::*;
use crate::authority::{NamespaceKey as _, Record, RestoreHeadKey, RestoreRecordKey};
use crate::records::publication::{decode_body, encode_body};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{NamespaceId, RestoreId, TenantId};

fn ns(n: u8) -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes([1; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([n; 16]).unwrap(),
    }
}

fn planned() -> RestoreRecord {
    RestoreRecord {
        restore_id: vec![0xD6; 16],
        operation_id: Vec::new(),
        policy_id: vec![0xB1; 16],
        dest_id: vec![0xD1; 16],
        repository_id: vec![0xB2; 16],
        selector: Some(RestoreSelectorBody {
            kind: SELECTOR_SEQ,
            requested_seq: 3,
        }),
        resolved_seq: 3,
        allow_unsealed: false,
        target_mode: TARGET_REPLACE,
        scope: SCOPE_NAMESPACE,
        trust_anchor_spki: vec![0x30; 91],
        trust_anchor_sha256: vec![0xA5; 32],
        checkpoint_id: vec![0xC4; 16],
        manifest_digest: vec![0xD9; 32],
        base_seq: 3,
        plan_digest: vec![0x9D; 32],
        stage_generation: 0,
        state: RestoreRecordState::Planned as i32,
        failure_code: String::new(),
        dependencies: Some(RestoreDependenciesBody::default()),
        requested_by: vec![0x5A; 16],
        staged_batches: 0,
        staged_rows: 0,
        stage_chain: Vec::new(),
        last_batch_digest: Vec::new(),
        discard_pending: false,
        restored_levels: Vec::new(),
        reservation_id: Vec::new(),
        reserve_estimate: None,
        record_lease: Vec::new(),
        driver_node: Vec::new(),
    }
}

fn failed() -> RestoreRecord {
    RestoreRecord {
        selector: Some(RestoreSelectorBody {
            kind: SELECTOR_LATEST,
            requested_seq: 0,
        }),
        checkpoint_id: Vec::new(),
        manifest_digest: Vec::new(),
        plan_digest: Vec::new(),
        base_seq: 0,
        state: RestoreRecordState::Failed as i32,
        failure_code: "BAK_SCHEMA_UNSUPPORTED".into(),
        dependencies: Some(RestoreDependenciesBody {
            unsupported_schemas: vec!["checkpoint kind incremental".into()],
            ..RestoreDependenciesBody::default()
        }),
        ..planned()
    }
}

/// Encodes `r` through the record codec and decodes it back.
fn round_trip<R: Record + PartialEq + core::fmt::Debug>(r: &R) {
    let mut body = Vec::new();
    r.encode_body(&mut body).unwrap();
    let back = R::decode_body(&body, RESTORE_SCHEMA_VERSION).unwrap();
    assert_eq!(&back, r);
    let mut again = Vec::new();
    back.encode_body(&mut again).unwrap();
    assert_eq!(again, body, "one encoding per body");
}

#[test]
fn t41_restore_record_round_trips() {
    assert_eq!(
        (
            <RestoreRecord as Record>::SCHEMA_ID,
            <RestoreHead as Record>::SCHEMA_ID
        ),
        (0x034F, 0x0350)
    );
    round_trip(&planned());
    round_trip(&failed());
    let aborted = RestoreRecord {
        state: RestoreRecordState::Aborted as i32,
        ..planned()
    };
    round_trip(&aborted);
    round_trip(&RestoreHead { open: None });
    round_trip(&RestoreHead {
        open: Some(vec![0xD6; 16]),
    });
    // the generic body codec agrees, and a newer schema version is refused, never read
    assert_eq!(
        decode_body::<RestoreRecord>(&encode_body(&planned()).unwrap()).unwrap(),
        planned()
    );
    let mut body = Vec::new();
    planned().encode_body(&mut body).unwrap();
    assert!(RestoreRecord::decode_body(&body, 2).is_err());
    // SEAM-03 INV-MD-38: a reserved field (22, protection_outcome) is never stripped: the body is refused
    let mut reserved = body.clone();
    reserved.extend_from_slice(&[0xB0, 0x01, 0x01]);
    assert!(RestoreRecord::decode_body(&reserved, 1).is_err());
}

#[test]
fn t41_restore_record_v1_rules_are_refused() {
    let p = planned;
    let cases: Vec<(&str, RestoreRecord)> = vec![
        (
            "zero restore_id",
            RestoreRecord {
                restore_id: vec![0; 16],
                ..p()
            },
        ),
        (
            "short policy_id",
            RestoreRecord {
                policy_id: vec![1; 15],
                ..p()
            },
        ),
        (
            "operation_id set",
            RestoreRecord {
                operation_id: vec![1; 16],
                ..p()
            },
        ),
        (
            "no selector",
            RestoreRecord {
                selector: None,
                ..p()
            },
        ),
        (
            "latest with a seq",
            RestoreRecord {
                selector: Some(RestoreSelectorBody {
                    kind: SELECTOR_LATEST,
                    requested_seq: 2,
                }),
                ..p()
            },
        ),
        (
            "unknown selector",
            RestoreRecord {
                selector: Some(RestoreSelectorBody {
                    kind: 3,
                    requested_seq: 0,
                }),
                ..p()
            },
        ),
        (
            "resolved 0",
            RestoreRecord {
                resolved_seq: 0,
                ..p()
            },
        ),
        (
            "unsealed",
            RestoreRecord {
                allow_unsealed: true,
                ..p()
            },
        ),
        (
            "mode 3",
            RestoreRecord {
                target_mode: 3,
                ..p()
            },
        ),
        ("bucket scope", RestoreRecord { scope: 2, ..p() }),
        (
            "no anchor",
            RestoreRecord {
                trust_anchor_spki: Vec::new(),
                ..p()
            },
        ),
        (
            "long anchor",
            RestoreRecord {
                trust_anchor_spki: vec![0x30; MAX_ANCHOR_LEN + 1],
                ..p()
            },
        ),
        (
            "anchor digest 31",
            RestoreRecord {
                trust_anchor_sha256: vec![1; 31],
                ..p()
            },
        ),
        (
            "staged generation",
            RestoreRecord {
                stage_generation: 1,
                ..p()
            },
        ),
        (
            "Planning (never durable in v1)",
            RestoreRecord {
                state: RestoreRecordState::Planning as i32,
                ..p()
            },
        ),
        (
            "Staged (a later slice's)",
            RestoreRecord {
                state: RestoreRecordState::Staged as i32,
                stage_generation: 1,
                ..p()
            },
        ),
        (
            "Verified with nothing staged",
            RestoreRecord {
                state: RestoreRecordState::Verified as i32,
                stage_generation: 1,
                ..p()
            },
        ),
        ("state 0", RestoreRecord { state: 0, ..p() }),
        (
            "planned without ck",
            RestoreRecord {
                checkpoint_id: Vec::new(),
                ..p()
            },
        ),
        (
            "planned without digest",
            RestoreRecord {
                plan_digest: Vec::new(),
                ..p()
            },
        ),
        ("planned not Full", RestoreRecord { base_seq: 2, ..p() }),
        (
            "planned with a code",
            RestoreRecord {
                failure_code: "BAK_X".into(),
                ..p()
            },
        ),
        (
            "failed without a code",
            RestoreRecord {
                failure_code: String::new(),
                ..failed()
            },
        ),
        (
            "failed lowercase code",
            RestoreRecord {
                failure_code: "bak_x".into(),
                ..failed()
            },
        ),
        (
            "no dependencies",
            RestoreRecord {
                dependencies: None,
                ..p()
            },
        ),
        (
            "empty dependency",
            RestoreRecord {
                dependencies: Some(RestoreDependenciesBody {
                    missing_keys: vec![String::new()],
                    ..RestoreDependenciesBody::default()
                }),
                ..p()
            },
        ),
    ];
    for (what, r) in cases {
        assert!(encode_body(&r).is_err(), "{what}");
    }
    assert!(
        encode_body(&RestoreHead {
            open: Some(vec![0; 16])
        })
        .is_err()
    );
    assert!(
        encode_body(&RestoreHead {
            open: Some(vec![1; 15])
        })
        .is_err()
    );
}

#[test]
fn t41_restore_head_under_another_namespace_is_refused() {
    let (a, b) = (ns(2), ns(3));
    // SEAM-24 INV-BAK-12: a namespace's head is stored under its own id only
    let own = RestoreHeadKey {
        namespace: a.namespace,
    }
    .encode_in(&a)
    .unwrap();
    let head = RestoreHead {
        open: Some(vec![0xD6; 16]),
    };
    assert_eq!(head.self_key_in(&a).unwrap(), Some(own.clone()));
    // a head row under namespace B's id inside namespace A is not A's head (CP-019's read refuses it)
    let foreign = RestoreHeadKey {
        namespace: b.namespace,
    }
    .encode_in(&a)
    .unwrap();
    assert_ne!(head.self_key_in(&a).unwrap(), Some(foreign));
    // SEAM-03 INV-MD-38: a record naming another restore than its key is refused the same way
    let key = RestoreRecordKey {
        restore: RestoreId::from_bytes([0xD6; 16]).unwrap(),
    }
    .encode_in(&a)
    .unwrap();
    let mut r = planned();
    assert_eq!(r.self_key_in(&a).unwrap(), Some(key.clone()));
    r.restore_id = vec![0xD7; 16];
    assert_ne!(r.self_key_in(&a).unwrap(), Some(key));
}

/// S4.18 T4-2 ALLOW: Validated (generation 0) and Staging (generation ≥ 1) are stored, and a Failed or Aborted restore
/// keeps whatever generation it reached.
#[test]
fn t42_validated_and_staging_are_stored() {
    let validated = RestoreRecord {
        state: RestoreRecordState::Validated as i32,
        ..planned()
    };
    round_trip(&validated);
    for g in [1, 2, u64::MAX] {
        round_trip(&RestoreRecord {
            state: RestoreRecordState::Staging as i32,
            stage_generation: g,
            ..planned()
        });
        round_trip(&RestoreRecord {
            state: RestoreRecordState::Aborted as i32,
            stage_generation: g,
            ..planned()
        });
        round_trip(&RestoreRecord {
            stage_generation: g,
            ..failed()
        });
    }
    assert!(RestoreRecordState::Validated.stored_in_v1());
    assert!(RestoreRecordState::Staging.stored_in_v1());
    // (S4.18 T4-3a) Staged is stored, (T4-3b) and Verified; Promoting and Completed still arrive with their slices
    assert!(RestoreRecordState::Staged.stored_in_v1());
    assert!(RestoreRecordState::Verified.stored_in_v1());
    for later in [RestoreRecordState::Promoting, RestoreRecordState::Completed] {
        assert!(!later.stored_in_v1(), "{later:?}");
        assert!(
            encode_body(&RestoreRecord {
                state: later as i32,
                stage_generation: 1,
                ..staged_with(1)
            })
            .is_err(),
            "{later:?}"
        );
    }
}

/// A Staging record at generation 1 with `n` batches staged (the cursor's two digests set when `n` ≥ 1).
fn staging_with(n: u32) -> RestoreRecord {
    RestoreRecord {
        state: RestoreRecordState::Staging as i32,
        stage_generation: 1,
        staged_batches: n,
        staged_rows: u64::from(n) * 3,
        stage_chain: if n > 0 { vec![0xC7; 32] } else { Vec::new() },
        last_batch_digest: if n > 0 { vec![0xD7; 32] } else { Vec::new() },
        driver_node: vec![0xA7; 16],
        ..planned()
    }
}

fn staged_with(n: u32) -> RestoreRecord {
    RestoreRecord {
        state: RestoreRecordState::Staged as i32,
        ..staging_with(n)
    }
}

/// S4.18 T4-3a ALLOW: the staging cursor round-trips on Staging (zero or more batches) and Staged (one or more), and a
/// Failed or Aborted restore may owe a discard.
#[test]
fn t43a_staged_and_the_cursor_are_stored() {
    round_trip(&staging_with(0));
    round_trip(&staging_with(1));
    round_trip(&staging_with(u32::MAX));
    round_trip(&staged_with(1));
    round_trip(&RestoreRecord {
        state: RestoreRecordState::Aborted as i32,
        discard_pending: true,
        ..staging_with(2)
    });
    round_trip(&RestoreRecord {
        discard_pending: true,
        staged_batches: 1,
        staged_rows: 1,
        stage_chain: vec![0xC7; 32],
        last_batch_digest: vec![0xD7; 32],
        stage_generation: 3,
        ..failed()
    });
}

/// S4.18 T4-3a DENY: a cursor before Staging, a Staged restore with nothing staged or at generation 0, digests of the
/// wrong shape, rows without a batch and a discard owed by a live restore are refused.
#[test]
fn t43a_cursor_rules_are_enforced() {
    let cases: Vec<(&str, RestoreRecord)> = vec![
        (
            "planned with a batch",
            RestoreRecord {
                state: RestoreRecordState::Planned as i32,
                stage_generation: 0,
                driver_node: Vec::new(),
                ..staging_with(1)
            },
        ),
        (
            "validated with a batch",
            RestoreRecord {
                state: RestoreRecordState::Validated as i32,
                stage_generation: 0,
                driver_node: Vec::new(),
                ..staging_with(1)
            },
        ),
        ("staged with nothing staged", staged_with(0)),
        (
            "staged at generation 0",
            RestoreRecord {
                stage_generation: 0,
                ..staged_with(1)
            },
        ),
        (
            "a batch without its chain",
            RestoreRecord {
                stage_chain: Vec::new(),
                ..staging_with(1)
            },
        ),
        (
            "a 31-byte last digest",
            RestoreRecord {
                last_batch_digest: vec![0xD7; 31],
                ..staging_with(1)
            },
        ),
        (
            "a chain with no batch",
            RestoreRecord {
                stage_chain: vec![0xC7; 32],
                ..staging_with(0)
            },
        ),
        (
            "rows with no batch",
            RestoreRecord {
                staged_rows: 1,
                ..staging_with(0)
            },
        ),
        (
            "a discard owed while staging",
            RestoreRecord {
                discard_pending: true,
                ..staging_with(1)
            },
        ),
        (
            "a discard owed while staged",
            RestoreRecord {
                discard_pending: true,
                ..staged_with(1)
            },
        ),
        (
            "a discard owed while planned",
            RestoreRecord {
                discard_pending: true,
                ..planned()
            },
        ),
    ];
    for (what, r) in cases {
        assert!(encode_body(&r).is_err(), "{what}");
    }
}

fn level(b: u8, bytes: u64, versions: u64) -> RestoredLevelBody {
    RestoredLevelBody {
        bucket_id: vec![b; 16],
        logical_total_bytes: bytes,
        versions,
    }
}

fn verified_with(levels: Vec<RestoredLevelBody>) -> RestoreRecord {
    RestoreRecord {
        state: RestoreRecordState::Verified as i32,
        restored_levels: levels,
        ..staged_with(2)
    }
}

/// S4.18 T4-3b ALLOW: Verified round-trips with no, one and 1,024 levels; the levels survive an abort or a failure.
#[test]
fn t43b_verified_and_levels_stored() {
    round_trip(&verified_with(Vec::new()));
    round_trip(&verified_with(vec![level(1, 123, 3), level(2, 0, 0)]));
    let full: Vec<RestoredLevelBody> = (0..MAX_RESTORED_LEVELS)
        .map(|i| {
            let mut b = vec![0xB0; 16];
            b[14..].copy_from_slice(&u16::try_from(i).unwrap().to_be_bytes());
            RestoredLevelBody {
                bucket_id: b,
                logical_total_bytes: u64::MAX,
                versions: u64::MAX,
            }
        })
        .collect();
    let big = verified_with(full);
    round_trip(&big);
    assert!(encode_body(&big).unwrap().len() < crate::value::MAX_VALUE_LEN - 4096);
    round_trip(&RestoreRecord {
        state: RestoreRecordState::Aborted as i32,
        discard_pending: true,
        ..verified_with(vec![level(1, 5, 1)])
    });
    round_trip(&RestoreRecord {
        state: RestoreRecordState::Failed as i32,
        failure_code: "BAK_REPOSITORY_INTEGRITY".to_owned(),
        discard_pending: true,
        ..verified_with(vec![level(1, 5, 1)])
    });
}

/// S4.18 T4-3b DENY: levels before Verified, unsorted, duplicate, zero or short bucket IDs, more than 1,024 levels,
/// and a Verified record at generation 0, without a cursor or owing a discard are refused.
#[test]
fn t43b_levels_rules_refused() {
    let over: Vec<RestoredLevelBody> = (0..=MAX_RESTORED_LEVELS)
        .map(|i| {
            let mut b = vec![0xB0; 16];
            b[14..].copy_from_slice(&u16::try_from(i).unwrap().to_be_bytes());
            RestoredLevelBody {
                bucket_id: b,
                ..RestoredLevelBody::default()
            }
        })
        .collect();
    let cases: Vec<(&str, RestoreRecord)> = vec![
        (
            "levels while staged",
            RestoreRecord {
                restored_levels: vec![level(1, 1, 1)],
                ..staged_with(1)
            },
        ),
        (
            "levels while staging",
            RestoreRecord {
                restored_levels: vec![level(1, 1, 1)],
                ..staging_with(1)
            },
        ),
        (
            "levels while planned",
            RestoreRecord {
                restored_levels: vec![level(1, 1, 1)],
                ..planned()
            },
        ),
        (
            "unsorted",
            verified_with(vec![level(2, 0, 0), level(1, 0, 0)]),
        ),
        (
            "duplicate",
            verified_with(vec![level(1, 0, 0), level(1, 0, 0)]),
        ),
        ("zero bucket", verified_with(vec![level(0, 0, 0)])),
        (
            "short bucket",
            verified_with(vec![RestoredLevelBody {
                bucket_id: vec![1; 15],
                ..RestoredLevelBody::default()
            }]),
        ),
        ("over 1,024", verified_with(over)),
        (
            "verified at generation 0",
            RestoreRecord {
                stage_generation: 0,
                ..verified_with(Vec::new())
            },
        ),
        (
            "verified with nothing staged",
            RestoreRecord {
                state: RestoreRecordState::Verified as i32,
                ..staged_with(0)
            },
        ),
        (
            "verified owing a discard",
            RestoreRecord {
                discard_pending: true,
                ..verified_with(Vec::new())
            },
        ),
        (
            "verified without its plan digest",
            RestoreRecord {
                plan_digest: Vec::new(),
                ..verified_with(Vec::new())
            },
        ),
    ];
    for (what, r) in cases {
        assert!(encode_body(&r).is_err(), "{what}");
    }
}

/// S4.18 T4-2 DENY: Staging at generation 0, Validated or Planned at a non-zero generation, and Validated or Staging
/// without the plan's checkpoint, manifest digest or plan digest are refused.
#[test]
fn t42_stage_generation_and_planned_fields_are_enforced() {
    let validated = || RestoreRecord {
        state: RestoreRecordState::Validated as i32,
        ..planned()
    };
    let staging = || RestoreRecord {
        state: RestoreRecordState::Staging as i32,
        stage_generation: 1,
        ..planned()
    };
    let cases: Vec<(&str, RestoreRecord)> = vec![
        (
            "staging at generation 0",
            RestoreRecord {
                stage_generation: 0,
                ..staging()
            },
        ),
        (
            "validated at generation 1",
            RestoreRecord {
                stage_generation: 1,
                ..validated()
            },
        ),
        (
            "planned at generation 2",
            RestoreRecord {
                stage_generation: 2,
                ..planned()
            },
        ),
        (
            "validated without a plan digest",
            RestoreRecord {
                plan_digest: Vec::new(),
                ..validated()
            },
        ),
        (
            "validated without a checkpoint",
            RestoreRecord {
                checkpoint_id: Vec::new(),
                ..validated()
            },
        ),
        (
            "staging without a manifest digest",
            RestoreRecord {
                manifest_digest: Vec::new(),
                ..staging()
            },
        ),
        (
            "staging with a failure code",
            RestoreRecord {
                failure_code: "BAK_X".into(),
                ..staging()
            },
        ),
    ];
    for (what, r) in cases {
        assert!(encode_body(&r).is_err(), "{what}");
    }
}

/// S4.18 T4-3e ALLOW: field 30 round-trips on every state from Staging on (held, or kept after a fail or abort), and its
/// absence still decodes (a restore that reserved nothing, or one written before field 30).
#[test]
fn t43e_reservation_id_stored_from_staging_on() {
    let held = |r: RestoreRecord| RestoreRecord {
        reservation_id: vec![0x12; 16],
        ..r
    };
    round_trip(&held(staging_with(0)));
    round_trip(&held(staged_with(1)));
    round_trip(&held(verified_with(vec![level(1, 5, 1)])));
    round_trip(&held(RestoreRecord {
        state: RestoreRecordState::Aborted as i32,
        ..staging_with(0)
    }));
    round_trip(&staging_with(0));
    // a v1 body with no field 30 decodes as empty: the field is additive (the wire tag 30 is simply absent)
    let mut body = Vec::new();
    staging_with(0).encode_body(&mut body).unwrap();
    assert!(!body.windows(2).any(|w| w == [0xF2, 0x01]), "no tag 30");
    assert!(
        RestoreRecord::decode_body(&body, RESTORE_SCHEMA_VERSION)
            .unwrap()
            .reservation_id
            .is_empty()
    );
}

/// S4.18 T4-3e DENY: field 30 before Staging, short, long or all zero is refused.
#[test]
fn t43e_reservation_id_rules_refused() {
    let validated = RestoreRecord {
        state: RestoreRecordState::Validated as i32,
        ..planned()
    };
    let cases: Vec<(&str, RestoreRecord)> = vec![
        (
            "planned",
            RestoreRecord {
                reservation_id: vec![0x12; 16],
                ..planned()
            },
        ),
        (
            "validated",
            RestoreRecord {
                reservation_id: vec![0x12; 16],
                ..validated
            },
        ),
        (
            "short",
            RestoreRecord {
                reservation_id: vec![0x12; 15],
                ..staging_with(0)
            },
        ),
        (
            "long",
            RestoreRecord {
                reservation_id: vec![0x12; 17],
                ..staging_with(0)
            },
        ),
        (
            "all zero",
            RestoreRecord {
                reservation_id: vec![0; 16],
                ..staging_with(0)
            },
        ),
    ];
    for (what, r) in cases {
        assert!(encode_body(&r).is_err(), "{what}");
    }
}

/// S4.18 T4-3f-2a ALLOW: field 32 `record_lease` round-trips from Staging on (kept after a fail or abort), and a body
/// without it decodes as empty.
#[test]
fn t43f2_record_lease_stored_from_staging_on() {
    let held = |r: RestoreRecord| RestoreRecord {
        record_lease: vec![0x43; 16],
        ..r
    };
    round_trip(&held(staging_with(0)));
    round_trip(&held(staged_with(1)));
    round_trip(&held(verified_with(vec![level(1, 5, 1)])));
    round_trip(&held(RestoreRecord {
        state: RestoreRecordState::Aborted as i32,
        ..staging_with(0)
    }));
    let mut body = Vec::new();
    staging_with(0).encode_body(&mut body).unwrap();
    assert!(!body.windows(2).any(|w| w == [0x82, 0x02]), "no tag 32");
    assert!(
        RestoreRecord::decode_body(&body, RESTORE_SCHEMA_VERSION)
            .unwrap()
            .record_lease
            .is_empty()
    );
}

/// S4.18 T4-3f-2a DENY: field 32 before Staging, short, long or all zero is refused.
#[test]
fn t43f2_record_lease_rules_refused() {
    let validated = RestoreRecord {
        state: RestoreRecordState::Validated as i32,
        ..planned()
    };
    for (what, r) in [
        ("planned", planned(), vec![0x43; 16]),
        ("validated", validated, vec![0x43; 16]),
        ("short", staging_with(0), vec![0x43; 15]),
        ("long", staging_with(0), vec![0x43; 17]),
        ("all zero", staging_with(0), vec![0; 16]),
    ]
    .map(|(w, r, l)| {
        (
            w,
            RestoreRecord {
                record_lease: l,
                ..r
            },
        )
    }) {
        assert!(encode_body(&r).is_err(), "{what}");
    }
}

/// S4.18 T4-3f-2b ALLOW: field 33 `driver_node` round-trips from Staging on (kept after a fail or abort), `driven_by`
/// names only that node, and a body without it decodes as empty (unowned: driven by no node).
#[test]
fn t43f2b_driver_node_stored_from_staging_on() {
    round_trip(&staging_with(0));
    round_trip(&staged_with(1));
    round_trip(&RestoreRecord {
        driver_node: vec![0xA7; 16],
        ..verified_with(vec![level(1, 5, 1)])
    });
    round_trip(&RestoreRecord {
        state: RestoreRecordState::Failed as i32,
        failure_code: "BAK_RESTORE_STATE_CONFLICT".into(),
        ..staging_with(0)
    });
    let r = staging_with(0);
    assert!(r.driven_by(&[0xA7; 16]));
    assert!(!r.driven_by(&[0xB7; 16]), "another node");
    let mut body = Vec::new();
    r.encode_body(&mut body).unwrap();
    assert!(body.windows(2).any(|w| w == [0x8A, 0x02]), "tag 33 written");
    let unowned = RestoreRecord {
        driver_node: Vec::new(),
        ..staging_with(0)
    };
    let mut body = Vec::new();
    unowned.encode_body(&mut body).unwrap();
    assert!(!body.windows(2).any(|w| w == [0x8A, 0x02]), "no tag 33");
    let back = RestoreRecord::decode_body(&body, RESTORE_SCHEMA_VERSION).unwrap();
    assert!(back.driver_node.is_empty());
    assert!(!back.driven_by(&[0; 16]), "an unowned restore is no node's");
    assert!(!back.driven_by(&[0xA7; 16]));
}

/// S4.18 T4-3f-2b DENY: field 33 before Staging, short, long or all zero is refused.
#[test]
fn t43f2b_driver_node_rules_refused() {
    let validated = RestoreRecord {
        state: RestoreRecordState::Validated as i32,
        ..planned()
    };
    for (what, r, d) in [
        ("planned", planned(), vec![0xA7; 16]),
        ("validated", validated, vec![0xA7; 16]),
        ("short", staging_with(0), vec![0xA7; 15]),
        ("long", staging_with(0), vec![0xA7; 17]),
        ("all zero", staging_with(0), vec![0; 16]),
    ] {
        let r = RestoreRecord {
            driver_node: d,
            ..r
        };
        assert!(encode_body(&r).is_err(), "{what}");
        // the decoder refuses the same bytes (written around the encoder's check)
        let raw = prost::Message::encode_to_vec(&r);
        assert!(
            decode_body::<RestoreRecord>(&raw).is_err(),
            "{what} decoded"
        );
    }
}

/// S4.18 T4-3f ALLOW: field 31 round-trips with the plan on every planned state, an explicit 0 (a plan whose inventory
/// lists no records) stays present, and a body written before field 31 decodes as absent (its start is refused).
#[test]
fn t43f_reserve_estimate_stored() {
    let with = |e: u64, r: RestoreRecord| RestoreRecord {
        reserve_estimate: Some(e),
        ..r
    };
    round_trip(&with(4096, planned()));
    round_trip(&with(
        4096,
        RestoreRecord {
            state: RestoreRecordState::Validated as i32,
            ..planned()
        },
    ));
    round_trip(&with(60, staging_with(0)));
    round_trip(&with(60, staged_with(1)));
    round_trip(&with(60, verified_with(vec![level(1, 5, 1)])));
    // an explicit 0 is kept present, distinct from absent (the empty restore vs the old shape)
    let zero = with(0, planned());
    round_trip(&zero);
    let mut body = Vec::new();
    zero.encode_body(&mut body).unwrap();
    assert_eq!(
        RestoreRecord::decode_body(&body, RESTORE_SCHEMA_VERSION)
            .unwrap()
            .reserve_estimate,
        Some(0)
    );
    // a v1 body with no field 31 decodes as absent: the field is additive
    let mut old = Vec::new();
    planned().encode_body(&mut old).unwrap();
    assert!(!old.windows(2).any(|w| w == [0xF8, 0x01]), "no tag 31");
    assert_eq!(
        RestoreRecord::decode_body(&old, RESTORE_SCHEMA_VERSION)
            .unwrap()
            .reserve_estimate,
        None
    );
}

/// S4.18 T4-3f DENY: field 31 on a record that recorded no plan (a planning failure) is refused.
#[test]
fn t43f_reserve_estimate_without_a_plan_refused() {
    let r = RestoreRecord {
        reserve_estimate: Some(0),
        ..failed()
    };
    assert!(encode_body(&r).is_err());
    assert!(encode_body(&failed()).is_ok());
}
