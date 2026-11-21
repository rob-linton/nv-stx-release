//! S4.18 T2-1b: BackupState `0x0341` and Checkpoint `0x0342`. GOLDEN: the four fixtures of
//! `tools/fixture-ref/md_backup_state_body.py` decode to the values built here and re-encode byte for byte. DENY: each
//! v1 rule refused by `encode_body` (and so by every writer). Self-key: a body naming another id is refused.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::path::PathBuf;

use super::*;
use crate::authority::{BackupStateKey, CheckpointKey, NamespaceKey as _, Record};
use crate::records::publication::{decode_body, encode_body};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{BackupPolicyId, CheckpointId, NamespaceId, TenantId};

fn fixture(name: &str) -> Vec<u8> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/records/md/fixtures/backup-state-bodies/v1")
        .join(name);
    let hex = std::fs::read_to_string(p).unwrap();
    let hex = hex.trim();
    hex.as_bytes()
        .chunks(2)
        .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
        .collect()
}

fn barrier(ts: u64, last_order: Vec<u64>) -> BarrierBody {
    BarrierBody {
        barrier_ts: ts,
        partitions: u32::try_from(last_order.len()).unwrap(),
        last_order,
    }
}

fn accepted() -> AcceptedRefBody {
    AcceptedRefBody {
        seq: 1,
        barrier: Some(barrier(1_000, vec![3, 0, 7, 1])),
        manifest_digest: vec![0xD9; 32],
        accepted_commit_ts: 1_500,
    }
}

fn ticket() -> TicketBody {
    TicketBody {
        attempt: vec![0xBA; 16],
        checkpoint_id: vec![0xC4; 16],
        policy_generation: 1,
        repository_id: vec![0xB2; 16],
        seq: 2,
        kind: KIND_FULL,
        base_seq: 2,
        barrier: Some(barrier(2_000, vec![3, 2, 9, 1])),
        prev: Some(accepted()),
        snapshot_lease: vec![0x5E; 16],
        builder_fence: 4,
        encryption: ENCRYPTION_NONE,
        expires_at_tso_ms: 90_000,
        profile_version: 0,
        provider_profile_generation: 0,
    }
}

fn state_open() -> BackupState {
    BackupState {
        policy_id: vec![0xB1; 16],
        accepted: Some(accepted()),
        open: Some(ticket()),
        builder_fence: 4,
    }
}

fn checkpoint(state: CheckpointState) -> Checkpoint {
    let acc = state == CheckpointState::Accepted;
    Checkpoint {
        checkpoint_id: vec![0xC4; 16],
        attempt: vec![0xBA; 16],
        policy_id: vec![0xB1; 16],
        seq: 2,
        kind: KIND_FULL,
        base_seq: 2,
        barrier: Some(barrier(2_000, vec![3, 2, 9, 1])),
        manifest_digest: acc.then(|| vec![0xD9; 32]),
        state: state as i32,
        code: if matches!(
            state,
            CheckpointState::Rejected | CheckpointState::Abandoned
        ) {
            "BAK_CHECKPOINT_NOT_DURABLE".into()
        } else {
            String::new()
        },
        bytes: acc.then_some(4_096),
        accepted_commit_ts: acc.then_some(2_500),
    }
}

#[test]
fn t21b_golden_bodies_decode_to_the_values_and_reencode() {
    let first = BackupState {
        policy_id: vec![0xB1; 16],
        ..BackupState::default()
    };
    for (name, want) in [("state-open.hex", state_open()), ("state-first.hex", first)] {
        let bytes = fixture(name);
        assert_eq!(decode_body::<BackupState>(&bytes).unwrap(), want, "{name}");
        assert_eq!(encode_body(&want).unwrap(), bytes, "{name}");
    }
    for (name, s) in [
        ("checkpoint-accepted.hex", CheckpointState::Accepted),
        ("checkpoint-rejected.hex", CheckpointState::Rejected),
    ] {
        let bytes = fixture(name);
        assert_eq!(
            decode_body::<Checkpoint>(&bytes).unwrap(),
            checkpoint(s),
            "{name}"
        );
        assert_eq!(encode_body(&checkpoint(s)).unwrap(), bytes, "{name}");
    }
    // ALLOW: an Open and an Abandoned checkpoint too
    for s in [CheckpointState::Open, CheckpointState::Abandoned] {
        let b = encode_body(&checkpoint(s)).unwrap();
        assert_eq!(decode_body::<Checkpoint>(&b).unwrap(), checkpoint(s));
    }
}

#[test]
fn t21b_state_rules_are_refused() {
    let with = |f: &dyn Fn(&mut BackupState)| {
        let mut s = state_open();
        f(&mut s);
        encode_body(&s)
    };
    type Edit<'a> = &'a dyn Fn(&mut BackupState);
    let cases: [(&str, Edit<'_>); 12] = [
        ("zero policy", &|s| s.policy_id = vec![0; 16]),
        ("accepted seq 0", &|s| {
            s.accepted.as_mut().unwrap().seq = 0;
        }),
        // the A-commit's start TSO is never 0, in the state's ref and in the ticket's prev alike
        ("accepted commit ts 0", &|s| {
            s.accepted.as_mut().unwrap().accepted_commit_ts = 0;
            s.open
                .as_mut()
                .unwrap()
                .prev
                .as_mut()
                .unwrap()
                .accepted_commit_ts = 0;
        }),
        ("prev commit ts differs", &|s| {
            s.open
                .as_mut()
                .unwrap()
                .prev
                .as_mut()
                .unwrap()
                .accepted_commit_ts = 1_501;
        }),
        ("short digest", &|s| {
            s.accepted.as_mut().unwrap().manifest_digest = vec![1; 31];
        }),
        ("barrier length", &|s| {
            s.open
                .as_mut()
                .unwrap()
                .barrier
                .as_mut()
                .unwrap()
                .last_order
                .pop();
        }),
        ("incremental", &|s| s.open.as_mut().unwrap().kind = 2),
        ("base_seq", &|s| s.open.as_mut().unwrap().base_seq = 1),
        ("encrypted", &|s| {
            s.open.as_mut().unwrap().encryption = 0x0203
        }),
        ("prev differs", &|s| s.open.as_mut().unwrap().prev = None),
        ("seq skips", &|s| {
            let t = s.open.as_mut().unwrap();
            t.seq = 3;
            t.base_seq = 3;
        }),
        ("zero lease", &|s| {
            s.open.as_mut().unwrap().snapshot_lease = vec![0; 16]
        }),
    ];
    for (what, f) in cases {
        assert!(with(f).is_err(), "{what}");
    }
    // PRESERVE: the first ticket of a policy (nothing accepted, seq 1, no prev) is stored
    let mut t = ticket();
    (t.seq, t.base_seq, t.prev) = (1, 1, None);
    let first = BackupState {
        policy_id: vec![0xB1; 16],
        accepted: None,
        open: Some(t),
        builder_fence: 0,
    };
    assert!(encode_body(&first).is_ok());
}

#[test]
fn t21b_checkpoint_rules_are_refused() {
    let mut no_digest = checkpoint(CheckpointState::Accepted);
    no_digest.manifest_digest = None;
    let mut open_code = checkpoint(CheckpointState::Open);
    open_code.code = "BAK_X".into();
    let mut lower = checkpoint(CheckpointState::Rejected);
    lower.code = "bak_x".into();
    let mut uncoded = checkpoint(CheckpointState::Abandoned);
    uncoded.code = String::new();
    let mut unknown = checkpoint(CheckpointState::Open);
    unknown.state = 9;
    let mut digest_open = checkpoint(CheckpointState::Open);
    digest_open.manifest_digest = Some(vec![1; 32]);
    let mut no_ts = checkpoint(CheckpointState::Accepted);
    no_ts.accepted_commit_ts = None;
    let mut zero_ts = checkpoint(CheckpointState::Accepted);
    zero_ts.accepted_commit_ts = Some(0);
    let mut ts_open = checkpoint(CheckpointState::Open);
    ts_open.accepted_commit_ts = Some(2_500);
    let mut ts_rejected = checkpoint(CheckpointState::Rejected);
    ts_rejected.accepted_commit_ts = Some(2_500);
    for (what, c) in [
        ("accepted without digest", no_digest),
        ("open with code", open_code),
        ("lowercase code", lower),
        ("abandoned without code", uncoded),
        ("unknown state", unknown),
        ("open with digest", digest_open),
        ("accepted without commit ts", no_ts),
        ("accepted with commit ts 0", zero_ts),
        ("open with commit ts", ts_open),
        ("rejected with commit ts", ts_rejected),
    ] {
        assert!(encode_body(&c).is_err(), "{what}");
    }
}

#[test]
fn t21b_a_body_naming_another_id_than_its_key_is_refused() {
    let ns = NamespaceScope {
        tenant: TenantId::from_bytes([1; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([2; 16]).unwrap(),
    };
    let own = BackupStateKey {
        policy: BackupPolicyId::from_bytes([0xB1; 16]).unwrap(),
    }
    .encode_in(&ns)
    .unwrap();
    assert_eq!(state_open().self_key_in(&ns).unwrap(), Some(own));
    let ck = CheckpointKey {
        checkpoint: CheckpointId::from_bytes([0xC4; 16]).unwrap(),
    }
    .encode_in(&ns)
    .unwrap();
    let mut other = checkpoint(CheckpointState::Open);
    assert_eq!(other.self_key_in(&ns).unwrap(), Some(ck.clone()));
    other.checkpoint_id = vec![0xC5; 16];
    assert_ne!(other.self_key_in(&ns).unwrap(), Some(ck));
}

fn export(state: ExportState) -> ExportRecord {
    let completed = state == ExportState::Completed;
    ExportRecord {
        export_id: vec![0x84; 16],
        checkpoint_id: vec![0xC4; 16],
        policy_id: vec![0xB1; 16],
        seq: 2,
        barrier_ts: 2_000,
        snapshot_ts: 3_000,
        snapshot_lease: vec![0x5E; 16],
        expires_at_tso_ms: 90_000,
        state: state as i32,
        code: if state == ExportState::Failed {
            "ERR_SNAPSHOT_EXPIRED".into()
        } else {
            String::new()
        },
        export_root: "p/nvstx-exp/v1/xp_x/".into(),
        manifest_digest: completed.then(|| vec![0xD9; 32]),
        objects: completed.then_some(2),
        bytes: completed.then_some(10),
        requested_by: vec![0x9A; 16],
    }
}

/// S4.18 T5-1: ExportRecord `EXPORT_RECORD_SCHEMA_ID` (SEAM-24 §3.3 kind `0x07`). ALLOW: each state round-trips. DENY: each v1 rule.
#[test]
fn t51_export_record_rules() {
    for s in [
        ExportState::Open,
        ExportState::Completed,
        ExportState::Failed,
    ] {
        let e = export(s);
        let b = encode_body(&e).unwrap();
        assert_eq!(decode_body::<ExportRecord>(&b).unwrap(), e);
    }
    let mut no_digest = export(ExportState::Completed);
    no_digest.manifest_digest = None;
    let mut open_digest = export(ExportState::Open);
    open_digest.manifest_digest = Some(vec![1; 32]);
    let mut open_code = export(ExportState::Open);
    open_code.code = "BAK_X".into();
    let mut failed_uncoded = export(ExportState::Failed);
    failed_uncoded.code = String::new();
    let mut unknown = export(ExportState::Open);
    unknown.state = 9;
    let mut no_requester = export(ExportState::Open);
    no_requester.requested_by = vec![0; 16];
    let mut no_root = export(ExportState::Open);
    no_root.export_root = String::new();
    let mut zero_ts = export(ExportState::Open);
    zero_ts.snapshot_ts = 0;
    let mut short_digest = export(ExportState::Completed);
    short_digest.manifest_digest = Some(vec![1; 31]);
    for (what, e) in [
        ("completed without digest", no_digest),
        ("open with digest", open_digest),
        ("open with code", open_code),
        ("failed without code", failed_uncoded),
        ("unknown state", unknown),
        ("zero requester", no_requester),
        ("empty root", no_root),
        ("snapshot ts 0", zero_ts),
        ("short digest", short_digest),
    ] {
        assert!(encode_body(&e).is_err(), "{what}");
    }
}

#[test]
fn t51_an_export_record_naming_another_id_than_its_key_is_refused() {
    use crate::authority::ExportRecordKey;
    let ns = NamespaceScope {
        tenant: TenantId::from_bytes([1; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([2; 16]).unwrap(),
    };
    let key = ExportRecordKey {
        export: nv_stx_types::id::ExportId::from_bytes([0x84; 16]).unwrap(),
    }
    .encode_in(&ns)
    .unwrap();
    let mut e = export(ExportState::Open);
    assert_eq!(e.self_key_in(&ns).unwrap(), Some(key.clone()));
    e.export_id = vec![0x85; 16];
    assert_ne!(e.self_key_in(&ns).unwrap(), Some(key));
}
