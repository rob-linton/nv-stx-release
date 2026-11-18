//! `KmsAdmin` wire (SEAM-22 §3.19; WP-D3-14 task 6 slice 3a): round trips and strict-decode refusals, each DENY paired
//! with the valid request it was derived from.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use super::*;

fn ns() -> DmNamespaceScope {
    DmNamespaceScope {
        tenant: TenantId::from_bytes([0x66; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0x77; 16]).unwrap(),
    }
}

fn body(sub: DestroySubOp) -> KeyDestructionBody {
    let (reason, cooling_days) = match sub {
        DestroySubOp::Request | DestroySubOp::Approve => (7, 7),
        DestroySubOp::Cancel | DestroySubOp::Complete => (0, 0),
    };
    KeyDestructionBody {
        key_id: vec![0x0d; 16],
        version: 3,
        sub_op: sub.code(),
        reason,
        cooling_days,
    }
}

fn request() -> KmsAdminRequest {
    KmsAdminRequest {
        admin_version: ADMIN_VERSION,
        request_id: vec![0x01; 16],
        principal: Some(PrincipalContext {
            principal_id: vec![0x11; 16],
            roles: vec!["namespace.key-admin".to_owned()],
            session_id: vec![0x22; 16],
            authority: Some(AuthorityScope {
                kind: 2,
                id: vec![0x33; 16],
            }),
        }),
        authorization_assertion: vec![0x84; 300],
        scope: Some(KmsAdminRequest::namespace_scope(&ns())),
        op: OP_KEY_DESTRUCTION,
        op_body: body(DestroySubOp::Request).encode_body().unwrap().to_vec(),
        approval_id: Vec::new(),
        trace_context: Vec::new(),
    }
}

fn enc(r: &KmsAdminRequest) -> Vec<u8> {
    prost::Message::encode_to_vec(r)
}

#[test]
fn a_request_a_result_and_every_body_round_trip() {
    let r = request();
    let b = r.encode_body().unwrap();
    let back = decode_request(&b).unwrap();
    assert_eq!(back, r);
    assert_eq!(back.scope_typed().unwrap(), AdminScope::Namespace(ns()));
    assert_eq!(back.approval_typed().unwrap(), None);
    assert_eq!(back.op_code(), 0x0225);
    // the fleet and member scopes and an approval id
    for scope in [
        kms_admin_request::Scope::Fleet(Fleet {}),
        kms_admin_request::Scope::MemberId(vec![0x0e; 16]),
    ] {
        let mut r = request();
        r.scope = Some(scope);
        r.approval_id = vec![0x0b; 16];
        let back = decode_request(&r.encode_body().unwrap()).unwrap();
        assert_eq!(back, r);
        assert!(back.approval_typed().unwrap().is_some());
    }
    for sub in [
        DestroySubOp::Request,
        DestroySubOp::Approve,
        DestroySubOp::Cancel,
        DestroySubOp::Complete,
    ] {
        let b = body(sub);
        let back = KeyDestructionBody::decode_body(&b.encode_body().unwrap()).unwrap();
        assert_eq!(back, b);
        assert_eq!(back.sub_op_typed().unwrap(), sub);
        assert_eq!(back.key().unwrap().1.get(), 3);
    }
    let res = KmsAdminResult {
        status: STATUS_REFUSED,
        body: Vec::new(),
        approval_id: Vec::new(),
        audit_index: 9,
        detail: "AUZ_NOT_FOUND".to_owned(),
    };
    assert_eq!(
        KmsAdminResult::decode_body(&res.encode_body().unwrap()).unwrap(),
        res
    );
}

#[test]
fn an_unknown_op_or_version_is_refused() {
    // 0x0224 is no op of the §3.19 table (0x0223 RetireKey is carried since S4.3 PR-C)
    let mut r = request();
    r.op = 0x0224;
    assert_eq!(decode_request(&enc(&r)), Err(FrameError::Method(0x0224)));
    let mut r = request();
    r.op = 0x1_0225;
    assert_eq!(decode_request(&enc(&r)), Err(FrameError::Method(0x1_0225)));
    let mut r = request();
    r.admin_version = 2;
    assert_eq!(
        decode_request(&enc(&r)),
        Err(FrameError::Field("admin_version"))
    );
}

type Mutation = fn(&mut KmsAdminRequest);

fn case(f: Mutation, e: FrameError) -> (Mutation, FrameError) {
    (f, e)
}

#[test]
fn a_missing_or_malformed_field_is_refused() {
    let cases = [
        case(
            |r| r.authorization_assertion.clear(),
            FrameError::Field("authorization_assertion"),
        ),
        case(
            |r| r.authorization_assertion = vec![1; MAX_ASSERTION + 1],
            FrameError::Field("authorization_assertion"),
        ),
        case(|r| r.principal = None, FrameError::Field("principal")),
        case(|r| r.scope = None, FrameError::Field("scope")),
        case(|r| r.op_body.clear(), FrameError::Field("op_body")),
        case(
            |r| r.request_id = vec![1; 15],
            FrameError::Field("request_id"),
        ),
        case(
            |r| r.request_id = vec![0; 16],
            FrameError::Field("request_id"),
        ),
        case(
            |r| r.scope = Some(kms_admin_request::Scope::MemberId(vec![0; 16])),
            FrameError::Field("scope"),
        ),
        case(
            |r| r.approval_id = vec![1; 8],
            FrameError::Field("approval_id"),
        ),
        case(
            |r| r.trace_context = vec![1; MAX_TRACE_CONTEXT + 1],
            FrameError::Field("trace_context"),
        ),
        case(
            |r| {
                r.principal
                    .as_mut()
                    .unwrap()
                    .authority
                    .as_mut()
                    .unwrap()
                    .kind = 3
            },
            FrameError::Field("principal.authority"),
        ),
        case(
            |r| r.principal.as_mut().unwrap().roles = vec!["Key-Admin".to_owned()],
            FrameError::Field("principal.roles"),
        ),
        case(
            |r| r.principal.as_mut().unwrap().principal_id = vec![0; 16],
            FrameError::Field("principal.principal_id"),
        ),
    ];
    // PRESERVE
    assert!(decode_request(&enc(&request())).is_ok());
    for (mutate, want) in cases {
        let mut r = request();
        mutate(&mut r);
        assert_eq!(decode_request(&enc(&r)), Err(want.clone()));
        // the encoder refuses the same request
        assert_eq!(r.encode_body().map(|_| ()), Err(want));
    }
}

#[test]
fn a_non_canonical_truncated_or_oversized_frame_is_refused() {
    let good = enc(&request());
    // an unknown field (tag 15, varint 1) appended
    let mut unknown = good.clone();
    unknown.extend([0x78, 0x01]);
    assert!(decode_request(&unknown).is_err());
    // a singular field repeated (op again at the end)
    let mut repeated = good.clone();
    repeated.extend([0x40, 0xa5, 0x04]);
    assert!(decode_request(&repeated).is_err());
    // an explicit default (trace_context present and empty) is not the canonical form
    let mut explicit = good.clone();
    explicit.extend([0x5a, 0x00]);
    assert!(decode_request(&explicit).is_err());
    // truncated
    assert!(decode_request(&good[..good.len() - 1]).is_err());
    // above the hard cap, refused before decoding
    let big = vec![0u8; MAX_REQUEST + 1];
    assert_eq!(
        decode_request(&big),
        Err(FrameError::Oversize(
            u32::try_from(MAX_REQUEST + 1).unwrap()
        ))
    );
}

/// Op 0x0222: a request carrying a `RevokeKeyBody` decodes, and the body round trips. The body is strict: a zero key
/// or version, no reason, a reason past 7 and a billing or licensing reason are refused (SEAM-22 INV-KMS-21: billing
/// or licence never revokes); every §3.11 reason 1..7 decodes.
#[test]
fn a_revoke_request_decodes_and_its_body_is_strict() {
    let good = RevokeKeyBody {
        key_id: vec![0x0d; 16],
        version: 2,
        reason: 2,
    };
    let mut r = request();
    r.op = OP_REVOKE_KEY;
    r.op_body = good.encode_body().unwrap().to_vec();
    let back = decode_request(&enc(&r)).unwrap();
    assert_eq!(back.op_code(), 0x0222);
    assert_eq!(RevokeKeyBody::decode_body(&back.op_body).unwrap(), good);
    for reason in 1..=7 {
        let b = RevokeKeyBody {
            reason,
            ..good.clone()
        };
        RevokeKeyBody::decode_body(&prost::Message::encode_to_vec(&b)).unwrap();
    }
    let cases: Vec<(RevokeKeyBody, &str)> = vec![
        (
            RevokeKeyBody {
                key_id: vec![0; 16],
                ..good.clone()
            },
            "key_id",
        ),
        (
            RevokeKeyBody {
                version: 0,
                ..good.clone()
            },
            "version",
        ),
        (
            RevokeKeyBody {
                reason: 0,
                ..good.clone()
            },
            "reason",
        ),
        (
            RevokeKeyBody {
                reason: 8,
                ..good.clone()
            },
            "reason",
        ),
        (
            RevokeKeyBody {
                reason: REASON_BILLING,
                ..good.clone()
            },
            "reason",
        ),
        (
            RevokeKeyBody {
                reason: REASON_LICENSING,
                ..good.clone()
            },
            "reason",
        ),
    ];
    for (b, name) in cases {
        assert_eq!(
            RevokeKeyBody::decode_body(&prost::Message::encode_to_vec(&b)),
            Err(FrameError::Field(name))
        );
    }
}

/// Op 0x0223: a request carrying a `RetireKeyBody` decodes and the body round trips. Strict: a zero key or version,
/// sub-ops 1 and 2 (`RecoverKey`, `ReinstateKey`, not carried) and a census read at no snapshot or no time are
/// refused. Only a
/// present census with nothing outstanding proves the campaign complete: an absent one never reads as zero.
#[test]
fn a_retire_request_decodes_and_only_a_present_empty_census_is_complete() {
    let census = |outstanding| {
        Some(RewrapCensus {
            outstanding,
            snapshot_commit_ts: 7,
            census_at_ms: 1_793_577_600_000,
            oldest_open_staging_ms: 0,
            census_until_ms: 1_793_577_600_000,
        })
    };
    let good = RetireKeyBody {
        key_id: vec![0x0d; 16],
        version: 1,
        sub_op: RETIRE_SUB_OP_RETIRE,
        census: census(0),
    };
    let mut r = request();
    r.op = OP_RETIRE_KEY;
    r.op_body = good.encode_body().unwrap().to_vec();
    let back = decode_request(&enc(&r)).unwrap();
    assert_eq!(back.op_code(), 0x0223);
    let body = RetireKeyBody::decode_body(&back.op_body).unwrap();
    assert_eq!(body, good);
    assert!(body.campaign_complete());
    let open = RetireKeyBody {
        census: census(1),
        ..good.clone()
    };
    assert!(
        !RetireKeyBody::decode_body(&open.encode_body().unwrap())
            .unwrap()
            .campaign_complete()
    );
    let absent = RetireKeyBody {
        census: None,
        ..good.clone()
    };
    assert!(
        !RetireKeyBody::decode_body(&absent.encode_body().unwrap())
            .unwrap()
            .campaign_complete()
    );
    let cases: Vec<(RetireKeyBody, &str)> = vec![
        (
            RetireKeyBody {
                key_id: vec![0; 16],
                ..good.clone()
            },
            "key_id",
        ),
        (
            RetireKeyBody {
                version: 0,
                ..good.clone()
            },
            "version",
        ),
        (
            RetireKeyBody {
                sub_op: 1,
                ..good.clone()
            },
            "sub_op",
        ),
        (
            RetireKeyBody {
                sub_op: 2,
                ..good.clone()
            },
            "sub_op",
        ),
        (
            RetireKeyBody {
                census: Some(RewrapCensus {
                    outstanding: 0,
                    snapshot_commit_ts: 0,
                    census_at_ms: 1_793_577_600_000,
                    oldest_open_staging_ms: 0,
                    census_until_ms: 1_793_577_600_000,
                }),
                ..good.clone()
            },
            "census",
        ),
        (
            RetireKeyBody {
                census: Some(RewrapCensus {
                    outstanding: 0,
                    snapshot_commit_ts: 7,
                    census_at_ms: 0,
                    oldest_open_staging_ms: 0,
                    census_until_ms: 1_793_577_600_000,
                }),
                ..good.clone()
            },
            "census",
        ),
    ];
    for (b, name) in cases {
        assert_eq!(
            RetireKeyBody::decode_body(&prost::Message::encode_to_vec(&b)),
            Err(FrameError::Field(name))
        );
    }
}

/// Op 0x0220: a request carrying a `RotateKeyBody` decodes and the body round trips. Strict: a zero key ID, sub-op 0
/// and sub-op 2 (`GenerateKey`, not carried) are refused.
#[test]
fn a_rotate_request_decodes_and_its_body_is_strict() {
    let good = RotateKeyBody {
        key_id: vec![0x0d; 16],
        sub_op: ROTATE_SUB_OP_ROTATE,
    };
    let mut r = request();
    r.op = OP_ROTATE_KEY;
    r.op_body = good.encode_body().unwrap().to_vec();
    let back = decode_request(&enc(&r)).unwrap();
    assert_eq!(back.op_code(), 0x0220);
    assert_eq!(RotateKeyBody::decode_body(&back.op_body).unwrap(), good);
    let cases: Vec<(RotateKeyBody, &str)> = vec![
        (
            RotateKeyBody {
                key_id: vec![0; 16],
                ..good.clone()
            },
            "key_id",
        ),
        (
            RotateKeyBody {
                sub_op: 0,
                ..good.clone()
            },
            "sub_op",
        ),
        (
            RotateKeyBody {
                sub_op: 2,
                ..good.clone()
            },
            "sub_op",
        ),
    ];
    for (b, name) in cases {
        assert_eq!(
            RotateKeyBody::decode_body(&prost::Message::encode_to_vec(&b)),
            Err(FrameError::Field(name))
        );
    }
}

fn full_answer() -> GetKeyAnswer {
    let n = u64::try_from(GET_KEY_MAX_VERSIONS).unwrap();
    // the widest version numbers: the last `n` below `u64::MAX - 1`
    let first = u64::MAX.checked_sub(n.checked_add(1).unwrap()).unwrap();
    GetKeyAnswer {
        key_id: vec![0x0d; 16],
        current_active: u64::MAX - 1,
        next_version: u64::MAX,
        versions: (first..first.checked_add(n).unwrap())
            .map(|version| KeyVersionInfo {
                version,
                state: 6,
                decrypt_only_since_ms: 0,
            })
            .collect(),
        more: true,
    }
}

/// Op 0x0228: a request carrying a `GetKeyBody` decodes and the body round trips; a zero key ID is refused. The
/// largest answer (every version number at its widest) fits `KmsAdminResult.body`.
#[test]
fn a_get_key_request_decodes_and_its_answer_fits_the_result_body() {
    let good = GetKeyBody {
        key_id: vec![0x0d; 16],
        after_version: 0,
        sub_op: KEY_QUERY_GET,
    };
    let mut r = request();
    r.op = OP_GET_KEY;
    r.op_body = good.encode_body().unwrap().to_vec();
    let back = decode_request(&enc(&r)).unwrap();
    assert_eq!(back.op_code(), 0x0228);
    assert_eq!(GetKeyBody::decode_body(&back.op_body).unwrap(), good);
    let paged = GetKeyBody {
        after_version: 128,
        ..good.clone()
    };
    assert_eq!(
        GetKeyBody::decode_body(&paged.encode_body().unwrap()).unwrap(),
        paged
    );
    let zero = GetKeyBody {
        key_id: vec![0; 16],
        ..good
    };
    assert_eq!(
        GetKeyBody::decode_body(&prost::Message::encode_to_vec(&zero)),
        Err(FrameError::Field("key_id"))
    );
    let a = full_answer();
    let bytes = a.encode_body().unwrap();
    assert!(bytes.len() <= MAX_OP_BODY, "{} bytes", bytes.len());
    assert_eq!(GetKeyAnswer::decode_body(&bytes).unwrap(), a);
    let res = KmsAdminResult {
        status: STATUS_OK,
        body: bytes.to_vec(),
        approval_id: Vec::new(),
        audit_index: u64::MAX,
        detail: String::new(),
    };
    assert_eq!(
        KmsAdminResult::decode_body(&res.encode_body().unwrap()).unwrap(),
        res
    );
}

/// The answer is strict: a zero key, versions out of order, past `next_version` or with an unknown state, an
/// `Active` version at or past `next_version`, and one entry over the cap are refused.
fn full_list() -> ListKeysAnswer {
    ListKeysAnswer {
        keys: (0..LIST_KEYS_MAX)
            .map(|i| {
                let mut key_id = vec![0xf0; 16];
                key_id[15] = u8::try_from(i).unwrap();
                KeySummary {
                    key_id,
                    current_active: u64::MAX - 1,
                    next_version: u64::MAX,
                }
            })
            .collect(),
        more: true,
    }
}

/// Op 0x0228 `ListKeys`: the body with no cursor and with one round trips; a zero cursor, an `after_version` and an
/// unknown sub-op are refused. The largest answer (64 lineages, every number at its widest) fits the result body.
#[test]
fn a_list_keys_body_is_strict_and_its_answer_fits_the_result_body() {
    let first = GetKeyBody {
        key_id: Vec::new(),
        after_version: 0,
        sub_op: KEY_QUERY_LIST,
    };
    let next = GetKeyBody {
        key_id: vec![0x0d; 16],
        ..first.clone()
    };
    for b in [&first, &next] {
        let back = GetKeyBody::decode_body(&b.encode_body().unwrap()).unwrap();
        assert_eq!(&back, b);
    }
    assert_eq!(first.list_cursor().unwrap(), None);
    assert!(next.list_cursor().unwrap().is_some());
    let mut r = request();
    r.op = OP_GET_KEY;
    r.op_body = first.encode_body().unwrap().to_vec();
    assert_eq!(decode_request(&enc(&r)).unwrap().op_code(), 0x0228);
    let cases: [(GetKeyBody, &str); 3] = [
        (
            GetKeyBody {
                key_id: vec![0; 16],
                ..first.clone()
            },
            "key_id",
        ),
        (
            GetKeyBody {
                after_version: 1,
                ..first.clone()
            },
            "after_version",
        ),
        (
            GetKeyBody {
                sub_op: 2,
                ..first.clone()
            },
            "sub_op",
        ),
    ];
    for (b, name) in cases {
        assert_eq!(
            GetKeyBody::decode_body(&prost::Message::encode_to_vec(&b)),
            Err(FrameError::Field(name)),
            "{name}"
        );
    }
    // GetKey (sub-op 0) still needs its key
    let get_without_key = GetKeyBody {
        sub_op: KEY_QUERY_GET,
        ..first
    };
    assert_eq!(
        GetKeyBody::decode_body(&prost::Message::encode_to_vec(&get_without_key)),
        Err(FrameError::Field("key_id"))
    );

    let a = full_list();
    let bytes = a.encode_body().unwrap();
    assert!(bytes.len() <= MAX_OP_BODY, "{} bytes", bytes.len());
    assert_eq!(ListKeysAnswer::decode_body(&bytes).unwrap(), a);
}

/// The list answer is strict: a zero key, keys out of order or repeated, a bad version pair, and one entry over the cap
/// are refused.
#[test]
fn the_list_keys_answer_is_strict() {
    type Bad = fn(&mut ListKeysAnswer);
    let cases: [Bad; 6] = [
        |a| a.keys[0].key_id = vec![0; 16],
        |a| a.keys.swap(0, 1),
        |a| a.keys[1].key_id = a.keys[0].key_id.clone(),
        |a| a.keys[0].next_version = 0,
        |a| a.keys[0].current_active = a.keys[0].next_version,
        |a| {
            a.keys.push(KeySummary {
                key_id: vec![0xff; 16],
                current_active: 0,
                next_version: 1,
            })
        },
    ];
    for (i, f) in cases.into_iter().enumerate() {
        let mut a = full_list();
        f(&mut a);
        assert_eq!(
            ListKeysAnswer::decode_body(&prost::Message::encode_to_vec(&a)),
            Err(FrameError::Field("keys")),
            "case {i}"
        );
    }
}

#[test]
fn the_get_key_answer_is_strict() {
    type Bad = fn(&mut GetKeyAnswer);
    let cases: [(Bad, &str); 7] = [
        (|a| a.key_id = vec![0; 16], "key_id"),
        (|a| a.next_version = 0, "next_version"),
        (|a| a.current_active = a.next_version, "current_active"),
        (|a| a.versions.swap(0, 1), "versions"),
        (|a| a.versions[0].state = 7, "versions"),
        (|a| a.versions[0].version = 0, "versions"),
        (
            |a| {
                a.versions.push(KeyVersionInfo {
                    version: u64::MAX - 1,
                    state: 1,
                    decrypt_only_since_ms: 0,
                })
            },
            "versions",
        ),
    ];
    for (f, name) in cases {
        let mut a = full_answer();
        f(&mut a);
        assert_eq!(
            GetKeyAnswer::decode_body(&prost::Message::encode_to_vec(&a)),
            Err(FrameError::Field(name)),
            "{name}"
        );
    }
}

#[test]
fn the_destruction_body_is_strict() {
    let cases: Vec<(KeyDestructionBody, &str)> = vec![
        (
            KeyDestructionBody {
                key_id: vec![0; 16],
                ..body(DestroySubOp::Request)
            },
            "key_id",
        ),
        (
            KeyDestructionBody {
                version: 0,
                ..body(DestroySubOp::Request)
            },
            "version",
        ),
        (
            KeyDestructionBody {
                sub_op: 5,
                ..body(DestroySubOp::Request)
            },
            "sub_op",
        ),
        (
            KeyDestructionBody {
                reason: 0,
                ..body(DestroySubOp::Request)
            },
            "reason",
        ),
        (
            KeyDestructionBody {
                reason: 8,
                ..body(DestroySubOp::Approve)
            },
            "reason",
        ),
        (
            KeyDestructionBody {
                reason: 7,
                ..body(DestroySubOp::Cancel)
            },
            "reason",
        ),
        (
            KeyDestructionBody {
                cooling_days: 7,
                ..body(DestroySubOp::Complete)
            },
            "cooling_days",
        ),
    ];
    for (b, name) in cases {
        let bytes = prost::Message::encode_to_vec(&b);
        assert_eq!(
            KeyDestructionBody::decode_body(&bytes),
            Err(FrameError::Field(name))
        );
    }
    // PRESERVE: billing and licensing reasons decode (guard 8 refuses them, not the codec)
    for reason in [REASON_BILLING, REASON_LICENSING] {
        let b = KeyDestructionBody {
            reason,
            ..body(DestroySubOp::Request)
        };
        assert!(KeyDestructionBody::decode_body(&b.encode_body().unwrap()).is_ok());
    }
}

// ---- op 0x0201 RegisterSecurityDomain (WP-M0-20 task 4c slice 2c) ------------------------------------------------

fn register(bep: bool) -> RegisterSecurityDomainBody {
    RegisterSecurityDomainBody {
        security_domain_id: vec![0x5d; 16],
        bep_id: if bep { vec![0xbe; 16] } else { Vec::new() },
        suite_code: 0x0202,
        suite_version: 1,
    }
}

/// Golden bytes, derived by hand from the protobuf wire rules (field 1 and 2 length-delimited, 3 and 4 varint; 0x0202
/// is the varint `82 04`), so the encoder is checked against the format, not against itself. A request carrying the
/// body with op 0x0201 decodes; the body round trips with and without its optional `bep_id`.
#[test]
fn a_register_request_decodes_and_its_body_has_the_golden_bytes() {
    let mut want = vec![0x0a, 0x10];
    want.extend([0x5d; 16]);
    want.extend([0x12, 0x10]);
    want.extend([0xbe; 16]);
    want.extend([0x18, 0x82, 0x04, 0x20, 0x01]);
    let with_bep = register(true);
    assert_eq!(with_bep.encode_body().unwrap().to_vec(), want);
    let back = RegisterSecurityDomainBody::decode_body(&want).unwrap();
    assert_eq!(back, with_bep);
    assert_eq!(
        back.security_domain().unwrap(),
        SecurityDomainId::from_bytes([0x5d; 16]).unwrap()
    );
    assert_eq!(
        back.bep().unwrap(),
        Some(BucketEncryptionProfileId::from_bytes([0xbe; 16]).unwrap())
    );
    assert_eq!(back.suite().unwrap(), (0x0202, 1));

    let mut want = vec![0x0a, 0x10];
    want.extend([0x5d; 16]);
    want.extend([0x18, 0x82, 0x04, 0x20, 0x01]);
    let without = register(false);
    assert_eq!(without.encode_body().unwrap().to_vec(), want);
    let back = RegisterSecurityDomainBody::decode_body(&want).unwrap();
    assert_eq!(back.bep().unwrap(), None);

    let mut r = request();
    r.op = OP_REGISTER_SECURITY_DOMAIN;
    r.op_body = want;
    let back = decode_request(&enc(&r)).unwrap();
    assert_eq!(back.op_code(), 0x0201);
    assert_eq!(
        RegisterSecurityDomainBody::decode_body(&back.op_body).unwrap(),
        without
    );
    // PRESERVE: the highest suite version, and version 0, decode
    for suite_version in [0, 0xFFFF] {
        let b = RegisterSecurityDomainBody {
            suite_version,
            ..register(true)
        };
        RegisterSecurityDomainBody::decode_body(&prost::Message::encode_to_vec(&b)).unwrap();
    }
}

/// DENY (SEAM-22 INV-KMS-34; SEAM-15 INV-KEY-01): zero and wrong-length IDs, an absent security domain, suite `0x0000`,
/// `none` (`0x0201`), a code above `0xFFFF` or outside the encryption family, and a version above `0xFFFF` are each
/// refused naming the field; a non-canonical body (an unknown field, a repeated field) is refused.
#[test]
fn the_register_body_is_strict() {
    let cases: Vec<(RegisterSecurityDomainBody, &str)> = vec![
        (
            RegisterSecurityDomainBody {
                security_domain_id: Vec::new(),
                ..register(true)
            },
            "security_domain_id",
        ),
        (
            RegisterSecurityDomainBody {
                security_domain_id: vec![0; 16],
                ..register(true)
            },
            "security_domain_id",
        ),
        (
            RegisterSecurityDomainBody {
                security_domain_id: vec![0x5d; 15],
                ..register(true)
            },
            "security_domain_id",
        ),
        (
            RegisterSecurityDomainBody {
                bep_id: vec![0; 16],
                ..register(true)
            },
            "bep_id",
        ),
        (
            RegisterSecurityDomainBody {
                bep_id: vec![0xbe; 17],
                ..register(true)
            },
            "bep_id",
        ),
        (
            RegisterSecurityDomainBody {
                suite_code: 0,
                ..register(true)
            },
            "suite_code",
        ),
        (
            RegisterSecurityDomainBody {
                suite_code: SUITE_NONE,
                ..register(true)
            },
            "suite_code",
        ),
        (
            RegisterSecurityDomainBody {
                suite_code: 0x1_0202,
                ..register(true)
            },
            "suite_code",
        ),
        (
            RegisterSecurityDomainBody {
                suite_code: 0x0200,
                ..register(true)
            },
            "suite_code",
        ),
        (
            RegisterSecurityDomainBody {
                suite_code: 0x0101,
                ..register(true)
            },
            "suite_code",
        ),
        (
            RegisterSecurityDomainBody {
                suite_version: 0x1_0000,
                ..register(true)
            },
            "suite_version",
        ),
    ];
    for (b, name) in cases {
        assert_eq!(
            RegisterSecurityDomainBody::decode_body(&prost::Message::encode_to_vec(&b)),
            Err(FrameError::Field(name)),
            "{b:?}"
        );
        assert_eq!(b.encode_body().unwrap_err(), FrameError::Field(name));
    }
    let good = register(true).encode_body().unwrap().to_vec();
    let mut unknown = good.clone();
    unknown.extend([0x28, 0x01]);
    assert!(RegisterSecurityDomainBody::decode_body(&unknown).is_err());
    let mut repeated = good;
    repeated.extend([0x20, 0x01]);
    assert!(RegisterSecurityDomainBody::decode_body(&repeated).is_err());
}

/// The result: golden bytes for one flag set (fields 2 and 4 true: `10 01 20 01`), all flags, and none (the empty body
/// of an idempotent replay); each fits `KmsAdminResult.body`. A non-canonical `false` written out is refused.
#[test]
fn the_register_result_has_the_golden_bytes_and_fits_the_result_body() {
    let r = RegisterSecurityDomainResult {
        domain_created: false,
        security_domain_added: true,
        bep_created: false,
        default_recorded: true,
    };
    let bytes = r.encode_body().unwrap().to_vec();
    assert_eq!(bytes, vec![0x10, 0x01, 0x20, 0x01]);
    assert_eq!(
        RegisterSecurityDomainResult::decode_body(&bytes).unwrap(),
        r
    );
    let all = RegisterSecurityDomainResult {
        domain_created: true,
        security_domain_added: true,
        bep_created: true,
        default_recorded: true,
    };
    assert_eq!(
        all.encode_body().unwrap().to_vec(),
        vec![0x08, 0x01, 0x10, 0x01, 0x18, 0x01, 0x20, 0x01]
    );
    let replay = RegisterSecurityDomainResult::default();
    assert!(replay.encode_body().unwrap().is_empty());
    assert_eq!(
        RegisterSecurityDomainResult::decode_body(&[]).unwrap(),
        replay
    );
    assert!(RegisterSecurityDomainResult::decode_body(&[0x08, 0x00]).is_err());
    let res = KmsAdminResult {
        status: STATUS_OK,
        body: all.encode_body().unwrap().to_vec(),
        approval_id: Vec::new(),
        audit_index: 12,
        detail: String::new(),
    };
    assert_eq!(
        KmsAdminResult::decode_body(&res.encode_body().unwrap()).unwrap(),
        res
    );
}
