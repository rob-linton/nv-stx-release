//! BackupPolicy `0xB0` kind `0x01` body v1: ALLOW the create's shape (round trip); DENY one case per rule.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::super::publication::{decode_body, encode_body};
use super::*;

fn policy() -> BackupPolicy {
    BackupPolicy {
        policy_id: vec![0xB1; 16],
        generation: 1,
        dest_id: vec![0xD5; 16],
        egress_grant: vec![0x49; 16],
        repository_id: vec![0xB2; 16],
        interval_s: 3600,
        verify_every_s: 86_400,
        state: STATE_ACTIVE,
        required: false,
        backup_encryption: ENCRYPTION_NONE,
    }
}

#[test]
fn the_create_shape_round_trips() {
    let p = policy();
    assert_eq!(
        decode_body::<BackupPolicy>(&encode_body(&p).unwrap()).unwrap(),
        p
    );
    for interval_s in [MIN_INTERVAL_S, MAX_INTERVAL_S] {
        let p = BackupPolicy {
            interval_s,
            ..policy()
        };
        assert!(encode_body(&p).is_ok());
    }
}

#[test]
fn each_rule_refuses_its_case() {
    type Edit = fn(&mut BackupPolicy);
    let cases: &[(&str, Edit)] = &[
        ("zero policy_id", |p| p.policy_id = vec![0; 16]),
        ("short dest_id", |p| p.dest_id = vec![1; 15]),
        ("zero egress_grant", |p| p.egress_grant = vec![0; 16]),
        ("empty repository_id", |p| p.repository_id.clear()),
        ("generation 0", |p| p.generation = 0),
        ("interval below 300 s", |p| {
            p.interval_s = MIN_INTERVAL_S - 1
        }),
        ("interval above 7 d", |p| p.interval_s = MAX_INTERVAL_S + 1),
        ("verify_every 0", |p| p.verify_every_s = 0),
        ("state 0", |p| p.state = 0),
        ("Paused not yet", |p| p.state = 2),
        ("required reserved", |p| p.required = true),
        ("encryption 0x0000", |p| p.backup_encryption = 0),
        ("encryption not none", |p| p.backup_encryption = 0x0203),
    ];
    for (what, edit) in cases {
        let mut p = policy();
        edit(&mut p);
        assert!(encode_body(&p).is_err(), "{what} must be refused");
        let wire = prost::Message::encode_to_vec(&p);
        assert!(
            decode_body::<BackupPolicy>(&wire).is_err(),
            "{what} must not decode"
        );
    }
}
