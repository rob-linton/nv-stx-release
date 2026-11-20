//! S4.19 T1 slice 5: the system read records against the independent reference's goldens
//! (`tools/fixture-ref/telemetry/audit_ref.py`), byte for byte, and the codec's refusals of a record outside its form.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use super::*;
use nv_stx_telemetry::audit::decode;

/// The reference's bytes of `case`.
fn vector(case: &str) -> Vec<u8> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../schemas/telemetry/fixtures/audit/audit-event.v1.vectors.txt"
    );
    let text = std::fs::read_to_string(path).expect("harness: the SEAM-18 vectors");
    let block = text
        .split(&format!("== {case}\n"))
        .nth(1)
        .and_then(|b| b.split("\n\n").next())
        .expect("harness: the case");
    let hex: String = block
        .lines()
        .filter_map(|l| l.strip_prefix("hex: "))
        .collect();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("harness: hex"))
        .collect()
}

fn id(prefix: [u8; 2], last: u8) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..2].copy_from_slice(&prefix);
    b[15] = last;
    b
}

/// The reference's `eid(n)`.
fn eid(n: u8) -> [u8; 16] {
    let mut e = [0u8; 16];
    e[0] = 0xA0;
    e[1] = n;
    e[15] = n;
    e
}

fn read(action: u32, outcome: ReadOutcome) -> SystemRead {
    SystemRead {
        principal: id(*b"pr", 7),
        session: id(*b"se", 8),
        action,
        request_id: id(*b"rq", 5),
        outcome,
    }
}

/// ALLOW: the allowed get (binding and tenant), the allowed list (binding and count) and the denied list (the real
/// reason, the client's code) are each byte-identical to the reference golden built from the same inputs, and decode.
/// (S4.19 T1 slice 6) So are the allowed namespace list (tenant and count) and namespace get (owner tenant and
/// namespace); the tenant reads' goldens are unchanged (details field 5 absent).
#[test]
fn s419_t1e_system_read_events_match_the_reference_goldens() {
    const T0: i64 = 1_793_000_000_123_456_789;
    for (n, r, case) in [
        (
            89u8,
            read(
                ACTION_TENANTS_GET,
                ReadOutcome::Allowed {
                    binding: eid(189),
                    tenant: Some(id(*b"rq", 0x0d)),
                    returned: None,
                    namespace: None,
                },
            ),
            "kind-auz-system-read-allowed-get",
        ),
        (
            90,
            read(
                ACTION_TENANTS_LIST,
                ReadOutcome::Allowed {
                    binding: eid(190),
                    tenant: None,
                    returned: Some(0),
                    namespace: None,
                },
            ),
            "kind-auz-system-read-allowed-list",
        ),
        (
            91,
            read(ACTION_TENANTS_LIST, ReadOutcome::Denied(Denial::NoGrant)),
            "kind-auz-system-read-denied",
        ),
        // (S4.19 T1 slice 6) the namespace list (its tenant and its count) and the namespace get (the owner tenant and
        // the namespace, in details field 5)
        (
            92,
            read(
                ACTION_TENANTS_NAMESPACES_LIST,
                ReadOutcome::Allowed {
                    binding: eid(192),
                    tenant: Some(id(*b"rq", 0x0d)),
                    returned: Some(1),
                    namespace: None,
                },
            ),
            "kind-auz-system-read-allowed-namespaces-list",
        ),
        (
            93,
            read(
                ACTION_NAMESPACES_GET,
                ReadOutcome::Allowed {
                    binding: eid(193),
                    tenant: Some(id(*b"rq", 0x0d)),
                    returned: None,
                    namespace: Some(id(*b"ns", 3)),
                },
            ),
            "kind-auz-system-read-allowed-namespace-get",
        ),
    ] {
        let ev = event(eid(n), id(*b"nd", 1), T0 + i64::from(n), &r);
        let bytes = encode(&ev).expect("the codec admits it");
        assert_eq!(bytes, vector(case), "{case}");
        assert!(decode(&bytes).is_ok(), "{case}");
    }
}

/// DENY: an allowed record with no binding, a get without its tenant and a list without its count are refused by the
/// codec (so no such record is ever written, and the read they stand for is refused). (S4.19 T1 slice 6) So are a
/// namespace get without its namespace or tenant, a namespace list without its count or naming a namespace, a tenant
/// get naming a namespace and an action of no system read.
#[test]
fn s419_t1e_a_system_read_record_outside_its_form_is_refused() {
    for r in [
        read(
            ACTION_TENANTS_GET,
            ReadOutcome::Allowed {
                binding: [0; 16],
                tenant: Some(id(*b"tn", 1)),
                returned: None,
                namespace: None,
            },
        ),
        read(
            ACTION_TENANTS_GET,
            ReadOutcome::Allowed {
                binding: eid(1),
                tenant: None,
                returned: None,
                namespace: None,
            },
        ),
        read(
            ACTION_TENANTS_LIST,
            ReadOutcome::Allowed {
                binding: eid(1),
                tenant: None,
                returned: Some(257),
                namespace: None,
            },
        ),
        // (S4.19 T1 slice 6) a namespace get without its namespace or its tenant, a namespace list without its count or
        // naming a namespace, a tenant get naming a namespace, and an action of no system read
        read(
            ACTION_NAMESPACES_GET,
            ReadOutcome::Allowed {
                binding: eid(1),
                tenant: Some(id(*b"tn", 1)),
                returned: None,
                namespace: None,
            },
        ),
        read(
            ACTION_NAMESPACES_GET,
            ReadOutcome::Allowed {
                binding: eid(1),
                tenant: None,
                returned: None,
                namespace: Some(id(*b"ns", 3)),
            },
        ),
        read(
            ACTION_TENANTS_NAMESPACES_LIST,
            ReadOutcome::Allowed {
                binding: eid(1),
                tenant: Some(id(*b"tn", 1)),
                returned: None,
                namespace: None,
            },
        ),
        read(
            ACTION_TENANTS_NAMESPACES_LIST,
            ReadOutcome::Allowed {
                binding: eid(1),
                tenant: Some(id(*b"tn", 1)),
                returned: Some(1),
                namespace: Some(id(*b"ns", 3)),
            },
        ),
        read(
            ACTION_TENANTS_GET,
            ReadOutcome::Allowed {
                binding: eid(1),
                tenant: Some(id(*b"tn", 1)),
                returned: None,
                namespace: Some(id(*b"ns", 3)),
            },
        ),
        read(
            131,
            ReadOutcome::Allowed {
                binding: eid(1),
                tenant: Some(id(*b"tn", 1)),
                returned: None,
                namespace: None,
            },
        ),
    ] {
        assert!(record(id(*b"nd", 1), 1, &r).is_err(), "{r:?}");
    }
    for why in [
        Denial::NoGrant,
        Denial::StaleSession,
        Denial::RestrictedSession,
        Denial::OtherAudience,
    ] {
        // (S4.19 T1 slice 6) each of the four routes' denied record
        for action in [
            ACTION_TENANTS_GET,
            ACTION_TENANTS_LIST,
            ACTION_TENANTS_NAMESPACES_LIST,
            ACTION_NAMESPACES_GET,
        ] {
            let bytes = record(id(*b"nd", 1), 1, &read(action, ReadOutcome::Denied(why))).unwrap();
            assert!(decode(&bytes).is_ok(), "{why:?} {action}");
        }
    }
}
