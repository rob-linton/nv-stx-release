//! S4.19 T3: the BudgetGrant `0x0A` and GrantInstance `0x62` bodies: round trips, golden bytes, every broken rule.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::super::publication::{decode_body, encode_body};
use super::*;

/// `Max(4096)` in the SEAM-21 §3.5 record form.
fn max_4k() -> Vec<u8> {
    [vec![3], 4096u64.to_be_bytes().to_vec()].concat()
}

fn grant() -> BudgetGrant {
    BudgetGrant {
        grant_id: vec![0x47; 16],
        grant_kind: u32::from(GRANT_KIND_NAMESPACE),
        tenant_id: vec![0x21; 16],
        namespace_id: vec![0x22; 16],
        user_id: vec![0; 16],
        amounts: vec![GrantAmount {
            dimension: 0x0004,
            amount: max_4k(),
        }],
        guaranteed: Vec::new(),
        burst: Vec::new(),
        allowed_classes: Vec::new(),
        service_class: 0,
        grant_generation: 1,
        fence: 1,
        state: GRANT_STATE_ISSUED,
        pending: Vec::new(),
        source_generation: 2,
        issued_tso_ms: 0,
        accepted_tso_ms: 0,
    }
}

fn envelope() -> BudgetGrant {
    BudgetGrant {
        grant_kind: u32::from(GRANT_KIND_TENANT_ENVELOPE),
        namespace_id: vec![0; 16],
        amounts: vec![
            GrantAmount {
                dimension: 0x0001,
                amount: vec![1],
            },
            GrantAmount {
                dimension: 0x0004,
                amount: max_4k(),
            },
        ],
        guaranteed: vec![GrantGuarantee {
            dimension: 0x0004,
            bytes: 1024,
        }],
        burst: vec![2],
        allowed_classes: vec![1, 2],
        service_class: 1,
        ..grant()
    }
}

fn instance() -> GrantInstance {
    GrantInstance {
        grant_kind: u32::from(GRANT_KIND_NAMESPACE),
        grant_id: vec![0x47; 16],
        grant_generation: 1,
        fence: 1,
        amounts: vec![GrantAmount {
            dimension: 0x0004,
            amount: max_4k(),
        }],
        state: INSTANCE_STATE_ACTIVE,
        accepted_tso_ms: 0,
    }
}

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    s.as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

/// PRESERVE: a namespace grant, a principal grant, a tenant envelope (Disabled, guarantees, burst, classes) and an
/// instance round trip; a Reclaiming grant carries pending amounts.
#[test]
fn the_bodies_round_trip() {
    let mut principal = grant();
    principal.grant_kind = u32::from(GRANT_KIND_PRINCIPAL_NAMESPACE);
    principal.user_id = vec![0x0F; 16];
    let mut reclaiming = grant();
    reclaiming.state = GRANT_STATE_RECLAIMING;
    reclaiming.pending = vec![GrantAmount {
        dimension: 0x0004,
        amount: vec![2],
    }];
    for g in [grant(), principal, envelope(), reclaiming] {
        assert_eq!(
            decode_body::<BudgetGrant>(&encode_body(&g).unwrap()).unwrap(),
            g
        );
    }
    let i = instance();
    assert_eq!(
        decode_body::<GrantInstance>(&encode_body(&i).unwrap()).unwrap(),
        i
    );
    assert_eq!(BUDGET_GRANT_SCHEMA_ID, 0x1505);
    assert_eq!(GRANT_INSTANCE_SCHEMA_ID, 0x1506);
}

/// Golden bytes (the proto field numbers of `budget-grant.v1.proto` and `grant-instance.v1.proto`): a field renumber
/// or a type change fails here, not in a stored record.
#[test]
fn golden_bytes_pin_both_bodies() {
    let g = hex("0a10 47474747474747474747474747474747
         1001
         1a10 21212121212121212121212121212121
         2210 22222222222222222222222222222222
         2a10 00000000000000000000000000000000
         320d 0804 1209 03 0000000000001000
         5801 6001 6801 7802");
    assert_eq!(encode_body(&grant()).unwrap(), g);
    assert_eq!(decode_body::<BudgetGrant>(&g).unwrap(), grant());
    let i = hex("0801
         1210 47474747474747474747474747474747
         1801 2001
         2a0d 0804 1209 03 0000000000001000
         3001");
    assert_eq!(encode_body(&instance()).unwrap(), i);
    assert_eq!(decode_body::<GrantInstance>(&i).unwrap(), instance());
}

/// DENY: every broken rule of a BudgetGrant is refused by the writer and the reader alike.
#[test]
fn every_broken_grant_rule_is_refused() {
    type B = fn(&mut BudgetGrant);
    let cases: [(&str, B); 25] = [
        ("zero grant id", |g| g.grant_id = vec![0; 16]),
        ("short grant id", |g| g.grant_id = vec![1; 15]),
        ("kind 0", |g| g.grant_kind = 0),
        ("kind 4", |g| g.grant_kind = 4),
        ("kind 0x101", |g| g.grant_kind = 0x101),
        ("zero tenant", |g| g.tenant_id = vec![0; 16]),
        ("zero namespace on a namespace grant", |g| {
            g.namespace_id = vec![0; 16]
        }),
        ("short namespace", |g| g.namespace_id = vec![0x22; 15]),
        ("user on a namespace grant", |g| g.user_id = vec![0x0F; 16]),
        ("empty user field", |g| g.user_id.clear()),
        ("generation 0", |g| g.grant_generation = 0),
        ("fence 0", |g| g.fence = 0),
        ("state 0", |g| g.state = 0),
        ("state 5", |g| g.state = 5),
        ("a Disabled grant amount", |g| g.amounts[0].amount = vec![1]),
        ("a tag-0 amount", |g| g.amounts[0].amount = vec![0]),
        ("a truncated Max", |g| g.amounts[0].amount = vec![3, 0, 0]),
        ("dimension 0", |g| g.amounts[0].dimension = 0),
        ("dimension above u16", |g| g.amounts[0].dimension = 0x1_0000),
        ("repeated dimension", |g| {
            let a = g.amounts[0].clone();
            g.amounts.push(a);
        }),
        ("pending outside Reclaiming", |g| {
            g.pending = vec![GrantAmount {
                dimension: 4,
                amount: vec![2],
            }]
        }),
        ("burst on a grant", |g| g.burst = vec![2]),
        ("classes on a grant", |g| g.allowed_classes = vec![1]),
        ("service class on a grant", |g| g.service_class = 1),
        ("zero guarantee", |g| {
            g.guaranteed = vec![GrantGuarantee {
                dimension: 4,
                bytes: 0,
            }]
        }),
    ];
    for (what, f) in cases {
        let mut g = grant();
        f(&mut g);
        assert!(g.check().is_err(), "{what}");
        assert!(encode_body(&g).is_err(), "{what}: a writer never stores it");
    }
    // a principal grant carries no guarantee and names its principal
    let mut p = grant();
    p.grant_kind = u32::from(GRANT_KIND_PRINCIPAL_NAMESPACE);
    assert!(p.check().is_err(), "a principal grant with a zero user");
    p.user_id = vec![0x0F; 16];
    p.guaranteed = vec![GrantGuarantee {
        dimension: 4,
        bytes: 1,
    }];
    assert!(p.check().is_err(), "a principal grant with a guarantee");
    // an envelope names no namespace, and its pending amounts follow the same rules
    let mut e = envelope();
    e.namespace_id = vec![0x22; 16];
    assert!(e.check().is_err(), "an envelope with a namespace");
    let mut e = envelope();
    e.burst = vec![4];
    assert!(e.check().is_err(), "an envelope with a tag-4 burst");
    let mut e = envelope();
    e.allowed_classes = vec![1; 17];
    assert!(e.check().is_err(), "17 allowed classes");
    let mut r = grant();
    r.state = GRANT_STATE_RECLAIMING;
    r.pending = vec![GrantAmount {
        dimension: 4,
        amount: vec![1],
    }];
    assert!(r.check().is_err(), "a Disabled pending amount on a grant");
}

/// DENY: every broken rule of a GrantInstance is refused by the writer and the reader alike.
#[test]
fn every_broken_instance_rule_is_refused() {
    type I = fn(&mut GrantInstance);
    let cases: [(&str, I); 9] = [
        ("envelope kind", |i| i.grant_kind = 3),
        ("kind 0", |i| i.grant_kind = 0),
        ("zero grant id", |i| i.grant_id = vec![0; 16]),
        ("generation 0", |i| i.grant_generation = 0),
        ("fence 0", |i| i.fence = 0),
        ("state 0", |i| i.state = 0),
        ("state 5", |i| i.state = 5),
        ("Disabled amount", |i| i.amounts[0].amount = vec![1]),
        ("dimension 0", |i| i.amounts[0].dimension = 0),
    ];
    for (what, f) in cases {
        let mut i = instance();
        f(&mut i);
        assert!(i.check().is_err(), "{what}");
        assert!(encode_body(&i).is_err(), "{what}: a writer never stores it");
    }
}

/// (S4.19 T3 user grant) ALLOW: a 0x04 PrincipalEnvelope names its tenant and principal, no namespace, and may carry
/// `UnlimitedWithinParent` and `Disabled` amounts as an envelope does; it round trips. DENY: a 0x04 with a namespace,
/// with no principal, or with a guarantee (a principal scope holds none); kind 0x05 and 0x00 stay unkeyed.
#[test]
fn s419_t3_a_principal_envelope_names_its_principal_and_no_namespace() {
    let p = BudgetGrant {
        grant_kind: u32::from(GRANT_KIND_PRINCIPAL_ENVELOPE),
        namespace_id: vec![0; 16],
        user_id: vec![0x0F; 16],
        amounts: vec![
            GrantAmount {
                dimension: 0x0001,
                amount: vec![1],
            },
            GrantAmount {
                dimension: 0x0004,
                amount: vec![2],
            },
        ],
        state: GRANT_STATE_ACCEPTED,
        source_generation: 0,
        ..grant()
    };
    p.check().unwrap();
    assert_eq!(
        decode_body::<BudgetGrant>(&encode_body(&p).unwrap()).unwrap(),
        p
    );
    type B = fn(&mut BudgetGrant);
    let cases: [(&str, B); 5] = [
        ("a namespace", |g| g.namespace_id = vec![0x22; 16]),
        ("no principal", |g| g.user_id = vec![0; 16]),
        ("a guarantee", |g| {
            g.guaranteed = vec![GrantGuarantee {
                dimension: 4,
                bytes: 1,
            }]
        }),
        ("kind 5", |g| g.grant_kind = 5),
        ("kind 0", |g| g.grant_kind = 0),
    ];
    for (what, f) in cases {
        let mut g = p.clone();
        f(&mut g);
        assert!(g.check().is_err(), "{what}");
        assert!(encode_body(&g).is_err(), "{what}: a writer never stores it");
    }
}
