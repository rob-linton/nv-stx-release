//! S5.8 slice 1, SEAM-14 part I (nv-stx7's owner ruling of 15 November 2026): the additive `[System]` target of the
//! `internal.auz.evaluate` bodies. Round trips at the wire numbers; both or neither target kind is malformed; the
//! namespace encoding is unchanged; every System outcome round-trips through the echo check; an echo differing in any
//! field is refused; a System answer never reads as a namespace one, nor the reverse.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

const READ: &str = "mgmt:system.ingress_groups.read";
const RACKS: &str = "mgmt:namespaces.observability.racks.read";
const DIGEST: [u8; 32] = [0xD1; 32];

fn system() -> SystemEvaluateRequest {
    SystemEvaluateRequest {
        request_id: [0x11; 16],
        principal: PrincipalId::from_bytes([0xA1; 16]).unwrap(),
        principal_state_generation: PrincipalStateGeneration::new(3).unwrap(),
        action: READ.parse().unwrap(),
        cluster: ClusterId::from_bytes([0x0C; 16]).unwrap(),
    }
}

fn namespace() -> EvaluateRequest {
    EvaluateRequest {
        request_id: [0x11; 16],
        principal: PrincipalId::from_bytes([0xA1; 16]).unwrap(),
        principal_state_generation: PrincipalStateGeneration::new(3).unwrap(),
        action: RACKS.parse().unwrap(),
        tenant: TenantId::from_bytes([0x71; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0x72; 16]).unwrap(),
        kms_op: None,
    }
}

/// ALLOW: a System request round-trips through `decode_any_request`, its target carrying field 3 alone (tag 0x1a, 16
/// bytes); a namespace request still decodes through both decoders, byte for byte as before (no field 3 written).
#[test]
fn a_system_request_round_trips_and_the_namespace_encoding_is_unchanged() {
    let s = system();
    let body = encode_system_request(&s);
    assert_eq!(decode_any_request(&body), Ok(AnyRequest::System(s)));
    let target = AuthzEvaluateRequest::decode(body.as_slice())
        .unwrap()
        .target
        .unwrap();
    assert_eq!(
        target.encode_to_vec(),
        [&[0x1a, 16][..], &[0x0C; 16]].concat()
    );
    let n = namespace();
    let nbody = encode_request(&n);
    assert_eq!(
        decode_any_request(&nbody),
        Ok(AnyRequest::Namespace(n.clone()))
    );
    assert_eq!(decode_request(&nbody), Ok(n));
    // the namespace target is exactly fields 1 and 2
    let nt = AuthzEvaluateRequest::decode(nbody.as_slice())
        .unwrap()
        .target
        .unwrap();
    assert_eq!(
        nt.encode_to_vec(),
        [&[0x0a, 16][..], &[0x71; 16], &[0x12, 16], &[0x72; 16]].concat()
    );
}

/// DENY (Malformed): both a namespace field and the system field (the whole pair, the tenant alone, the namespace
/// alone), neither, a 15-byte or all-zero cluster, a zero request ID or state generation; `decode_request` refuses a
/// System body. Over the cap is refused before decoding.
#[test]
fn both_or_neither_target_kind_is_malformed() {
    let base =
        || AuthzEvaluateRequest::decode(encode_system_request(&system()).as_slice()).unwrap();
    let with_target = |t: AuthzTargetWire| AuthzEvaluateRequest {
        target: Some(t),
        ..base()
    };
    let sys = vec![0x0C; 16];
    let bad = [
        with_target(AuthzTargetWire {
            tenant_id: vec![0x71; 16],
            namespace_id: vec![0x72; 16],
            system_cluster_id: sys.clone(),
        }),
        with_target(AuthzTargetWire {
            tenant_id: vec![0x71; 16],
            namespace_id: Vec::new(),
            system_cluster_id: sys.clone(),
        }),
        with_target(AuthzTargetWire {
            tenant_id: Vec::new(),
            namespace_id: vec![0x72; 16],
            system_cluster_id: sys,
        }),
        with_target(AuthzTargetWire::default()),
        with_target(AuthzTargetWire {
            system_cluster_id: vec![0x0C; 15],
            ..AuthzTargetWire::default()
        }),
        with_target(AuthzTargetWire {
            system_cluster_id: vec![0; 16],
            ..AuthzTargetWire::default()
        }),
        AuthzEvaluateRequest {
            target: None,
            ..base()
        },
        AuthzEvaluateRequest {
            principal: None,
            ..base()
        },
        AuthzEvaluateRequest {
            request_id: vec![0; 16],
            ..base()
        },
        {
            let mut r = base();
            r.principal.as_mut().unwrap().principal_state_generation = 0;
            r
        },
    ];
    for b in bad {
        let body = b.encode_to_vec();
        assert_eq!(decode_any_request(&body), Err(Malformed), "{b:?}");
        assert_eq!(decode_request(&body), Err(Malformed), "{b:?}");
    }
    let mut big = encode_system_request(&system());
    big.resize(MAX_BODY + 1, 0);
    assert_eq!(decode_any_request(&big), Err(Malformed));
    // ALLOW beside them: the untouched System body
    assert!(matches!(
        decode_any_request(&encode_system_request(&system())),
        Ok(AnyRequest::System(_))
    ));
}

/// Every System outcome round-trips through the echo check; `ALLOW` carries the snapshot TSO and the digest.
#[test]
fn every_system_outcome_round_trips_through_the_echo_check() {
    let r = system();
    for a in [
        SystemAnswer::Allow {
            snapshot_ts: 42,
            facts_digest: DIGEST,
            binding: None,
        },
        // (S4.19 T1 slice 5) and with its granting binding (echo field 10)
        SystemAnswer::Allow {
            snapshot_ts: 42,
            facts_digest: DIGEST,
            binding: Some([0xB1; 16]),
        },
        SystemAnswer::Concealed,
        SystemAnswer::Stale,
        SystemAnswer::Unavailable(Unavailable::Quorum),
        SystemAnswer::Unavailable(Unavailable::Dependency),
    ] {
        let body = encode_system_result(&r, a);
        assert_eq!(decode_system_result(&body).unwrap().checked(&r), Ok(a));
    }
}

/// DENY: an echo that differs in the request ID, principal, action or cluster is `EchoMismatch`, never the answer.
#[test]
fn a_system_echo_that_differs_is_refused() {
    let r = system();
    let body = encode_system_result(
        &r,
        SystemAnswer::Allow {
            snapshot_ts: 42,
            facts_digest: DIGEST,
            binding: None,
        },
    );
    let others = [
        SystemEvaluateRequest {
            request_id: [0x12; 16],
            ..system()
        },
        SystemEvaluateRequest {
            principal: PrincipalId::from_bytes([0xA2; 16]).unwrap(),
            ..system()
        },
        SystemEvaluateRequest {
            action: "mgmt:system.ingress_groups.other".parse().unwrap(),
            ..system()
        },
        SystemEvaluateRequest {
            cluster: ClusterId::from_bytes([0x0D; 16]).unwrap(),
            ..system()
        },
    ];
    for o in others {
        assert_eq!(
            decode_system_result(&body).unwrap().checked(&o),
            Err(EchoMismatch)
        );
    }
}

/// DENY: a System result that is inconsistent: `ALLOW` without a TSO or with a 31-byte or absent digest, a TSO or digest
/// on another outcome, a reserved `DENIED`, an echo with a namespace or a policy generation or no cluster. A System
/// answer never decodes as a namespace one and a namespace answer never as a System one.
#[test]
fn the_system_result_decoder_refuses_inconsistent_answers_and_the_other_kind() {
    let r = system();
    let good = || {
        AuthzEvaluateResult::decode(
            encode_system_result(
                &r,
                SystemAnswer::Allow {
                    snapshot_ts: 42,
                    facts_digest: DIGEST,
                    binding: Some([0xB1; 16]),
                },
            )
            .as_slice(),
        )
        .unwrap()
    };
    let edit = |f: &dyn Fn(&mut AuthzEvaluateResult)| {
        let mut x = good();
        f(&mut x);
        x.encode_to_vec()
    };
    let bad = [
        edit(&|x| x.echo.as_mut().unwrap().snapshot_ts = 0),
        edit(&|x| x.echo.as_mut().unwrap().facts_digest = vec![0xD1; 31]),
        edit(&|x| x.echo.as_mut().unwrap().facts_digest.clear()),
        edit(&|x| x.outcome = AuthzEvaluateOutcome::Concealed as i32),
        edit(&|x| x.outcome = AuthzEvaluateOutcome::Denied as i32),
        edit(&|x| x.echo.as_mut().unwrap().tenant_id = vec![0x71; 16]),
        edit(&|x| x.echo.as_mut().unwrap().policy_generation = 1),
        edit(&|x| x.echo.as_mut().unwrap().system_cluster_id.clear()),
        edit(&|x| {
            x.outcome = AuthzEvaluateOutcome::Unavailable as i32;
            x.unavailable_code = "AUZ_DEPENDENCY_UNAVAILABLE".into();
        }),
        edit(&|x| x.echo = None),
        // (S4.19 T1 slice 5) a granting binding of 15 or 17 bytes, all-zero, or on another outcome
        edit(&|x| x.echo.as_mut().unwrap().granting_binding_id = vec![0xB1; 15]),
        edit(&|x| x.echo.as_mut().unwrap().granting_binding_id = vec![0xB1; 17]),
        edit(&|x| x.echo.as_mut().unwrap().granting_binding_id = vec![0; 16]),
        edit(&|x| {
            let e = x.echo.as_mut().unwrap();
            e.snapshot_ts = 0;
            e.facts_digest.clear();
            x.outcome = AuthzEvaluateOutcome::Concealed as i32;
        }),
    ];
    for b in &bad {
        assert!(decode_system_result(b).is_err(), "{b:?}");
    }
    // PRESERVE beside them: the unedited answer reads, with its binding
    assert_eq!(
        decode_system_result(&good().encode_to_vec())
            .unwrap()
            .checked(&r),
        Ok(SystemAnswer::Allow {
            snapshot_ts: 42,
            facts_digest: DIGEST,
            binding: Some([0xB1; 16]),
        })
    );
    // the two kinds never cross
    let sys_allow = encode_system_result(
        &r,
        SystemAnswer::Allow {
            snapshot_ts: 42,
            facts_digest: DIGEST,
            binding: None,
        },
    );
    assert_eq!(decode_result(&sys_allow), Err(Malformed));
    // (S4.19 T1 slice 5) a namespace answer carrying a granting binding is malformed
    let mut ns = AuthzEvaluateResult::decode(
        encode_result(
            &namespace(),
            Answer::Allow {
                policy_generation: 9,
            },
        )
        .as_slice(),
    )
    .unwrap();
    ns.echo.as_mut().unwrap().granting_binding_id = vec![0xB1; 16];
    assert_eq!(decode_result(&ns.encode_to_vec()), Err(Malformed));
    let sys_concealed = encode_system_result(&r, SystemAnswer::Concealed);
    assert_eq!(decode_result(&sys_concealed), Err(Malformed));
    let ns_concealed = encode_result(&namespace(), Answer::Concealed);
    assert!(decode_system_result(&ns_concealed).is_err());
    let ns_allow = encode_result(
        &namespace(),
        Answer::Allow {
            policy_generation: 9,
        },
    );
    assert!(decode_system_result(&ns_allow).is_err());
}
