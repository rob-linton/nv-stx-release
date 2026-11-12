//! S4.7: admission of an `IdentityMapping` `Dispatch` (SEAM-08 tag 12, SEAM-14 kind 13 target `IdentityAdmin`), both
//! halves, and the operations after it (`identity_mapping::serve`) against a recording stand-in for CP-019's
//! `identity_admin` calls. A child of `exec::tests`, so it shares that file's fixture; the tokens come from the same
//! independent reference (`tools/fixture-ref/d91_dispatch_admission_ref.py`, `token-identity-*`).

use super::*;
use crate::exec::bucket::{BucketAdmitted, admit_identity_mapping};
use nv_stx_auth::capability::BucketAdminTarget;
use nv_stx_kernel::authority::op;
use nv_stx_metadata::authority::MetadataScope;

/// The lb's identity-mapping claim of `operation` in namespace `n`: no bucket, no object.
fn identity_claim(n: u8, operation: nv_stx_types::context::OperationCode) -> ContextClaim {
    let parts = RequestParts {
        request_id: tid(REQUEST),
        target_scope: ns(n),
        operation,
        access: AccessClass::Admin,
        bucket: None,
        object: None,
        authorized_range: None,
        writer: None,
        placement: None,
        deadline: Deadline::after(Instant::now(), Duration::from_secs(5)),
    };
    let ctx = mint_request_context(&lb_authority(n), &lb_service(), parts).unwrap();
    ContextClaim::from_cbe_slice(&ctx.to_claim().to_cbe_vec()).unwrap()
}

/// A put of a principal subject (`0x0F` × 16) to `S-1-5-32-544`.
fn put_target() -> px::IdentityMappingTarget {
    px::IdentityMappingTarget {
        op: px::IDENTITY_MAPPING_OP_PUT,
        subject_kind: px::SUBJECT_KIND_PRINCIPAL,
        subject: vec![0x0F; 16],
        sid: SID_544.to_vec(),
        max_keys: 0,
    }
}

fn list_target(max_keys: u32) -> px::IdentityMappingTarget {
    px::IdentityMappingTarget {
        op: px::IDENTITY_MAPPING_OP_LIST,
        subject_kind: 0,
        subject: Vec::new(),
        sid: Vec::new(),
        max_keys,
    }
}

/// `S-1-5-32-544` in its MS-DTYP binary form (written as a literal).
const SID_544: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 0x20, 0, 0, 0, 0x20, 0x02, 0, 0];

fn identity_env(
    n: u8,
    claim: &ContextClaim,
    token: &str,
    grant: u64,
    t: px::IdentityMappingTarget,
) -> proto::Envelope {
    let mut d = dispatch(claim, v(token), grant, true);
    d.transport = Some(plan(false));
    let code = match t.op {
        px::IDENTITY_MAPPING_OP_PUT => nv_stx_rpc::exec::IDENTITY_MAPPING_OPERATION_PUT,
        px::IDENTITY_MAPPING_OP_GET => nv_stx_rpc::exec::IDENTITY_MAPPING_OPERATION_GET,
        px::IDENTITY_MAPPING_OP_DELETE => nv_stx_rpc::exec::IDENTITY_MAPPING_OPERATION_DELETE,
        _ => nv_stx_rpc::exec::IDENTITY_MAPPING_OPERATION_LIST,
    };
    d.op = code.to_be_bytes().to_vec();
    d.target = Some(px::TargetIdentity {
        kind: Some(px::target_identity::Kind::IdentityMapping(t)),
    });
    wrap(n, 1, Body::Dispatch(d), nv_stx_rpc::exec::method::DISPATCH)
}

impl Fx {
    fn admit_identity(
        &mut self,
        env: &proto::Envelope,
        carried: Option<[u8; 16]>,
        at: Instant,
    ) -> Result<BucketAdmitted, Refused> {
        let req = validate_envelope(env, negotiated()).expect("structurally valid");
        let ExecRequest::Dispatch(d, kind) = req else {
            panic!("a Dispatch");
        };
        assert_eq!(kind, TargetKind::IdentityMapping);
        let Some(px::target_identity::Kind::IdentityMapping(t)) =
            d.target.as_ref().and_then(|t| t.kind.as_ref())
        else {
            panic!("an IdentityMapping target");
        };
        let live = self.live.clone();
        let source: AuthoritySource<'_> = live.as_deref().map(|l| l as &dyn ExecAuthority);
        admit_identity_mapping(&mut self.s, source, carried, env, d, t, at)
    }
}

const CARRIED: Option<[u8; 16]> = Some([0x11; 16]);

#[track_caller]
fn identity_deny(r: Result<BucketAdmitted, Refused>, check: AdmitCheck, code: ErrorCode) {
    let e = match r {
        Err(e) => e,
        Ok(a) => panic!("admitted: {a:?}"),
    };
    assert_eq!(e.check, check, "{e:?}");
    assert_eq!(e.error.code(), code, "{e:?}");
}

/// PRESERVE: the namespace owner's PutIdentityMapping and ListIdentityMappings tokens admit in their own namespace with
/// a context naming no bucket, and open an `IdentityAdmin` metadata scope carrying the operation.
#[test]
fn identity_mapping_preserve_the_owner_token_admits_in_its_namespace() {
    for (operation, token, t) in [
        (
            op::PUT_IDENTITY_MAPPING,
            "token-identity-put-a",
            put_target(),
        ),
        (
            op::LIST_IDENTITY_MAPPINGS,
            "token-identity-list-a",
            list_target(256),
        ),
    ] {
        let mut fx = Fx::std();
        let g = fx.reserve_class(A, 1, 2, fx.t0).unwrap().grant_id;
        let env = identity_env(A, &identity_claim(A, operation), token, g, t);
        let a = fx.admit_identity(&env, CARRIED, fx.t0).expect("admitted");
        assert_eq!(a.ctx.operation(), operation);
        assert!(a.ctx.bucket().is_none() && a.ctx.object().is_none());
        assert_eq!(*a.ctx.scope(), ns(A));
        assert_eq!(
            a.capability.body().binding.target,
            BucketAdminTarget::IdentityAdmin
        );
        let s = MetadataScope::for_identity_admin(&a.ctx).expect("an IdentityAdmin scope");
        assert_eq!(s.operation(), Some(operation));
    }
}

/// DENY (paired with the preserve above, same fixture): another namespace's token in either direction; a list token
/// presented for a put (another operation); a CreateTenantPrincipal token presented as an identity-mapping one; no
/// carried guard set; a namespace the peer is not authorized for. Nothing is admitted, so nothing is read or written.
#[test]
fn identity_mapping_deny_another_namespaces_or_operations_token() {
    let put = op::PUT_IDENTITY_MAPPING;
    let mut fx = Fx::std();
    let g = fx.reserve_class(A, 1, 2, fx.t0).unwrap().grant_id;
    let env = identity_env(
        A,
        &identity_claim(A, put),
        "token-identity-put-b",
        g,
        put_target(),
    );
    identity_deny(
        fx.admit_identity(&env, CARRIED, fx.t0),
        AdmitCheck::Capability,
        auz::AUZ_CAPABILITY_INVALID,
    );
    let mut fx = Fx::std();
    let g = fx.reserve_class(B, 1, 2, fx.t0).unwrap().grant_id;
    let env = identity_env(
        B,
        &identity_claim(B, put),
        "token-identity-put-a",
        g,
        put_target(),
    );
    identity_deny(
        fx.admit_identity(&env, CARRIED, fx.t0),
        AdmitCheck::Capability,
        auz::AUZ_CAPABILITY_INVALID,
    );
    // a list's token for a put (step 5 compares the operation)
    let mut fx = Fx::std();
    let g = fx.reserve_class(A, 1, 2, fx.t0).unwrap().grant_id;
    let env = identity_env(
        A,
        &identity_claim(A, put),
        "token-identity-list-a",
        g,
        put_target(),
    );
    identity_deny(
        fx.admit_identity(&env, CARRIED, fx.t0),
        AdmitCheck::Capability,
        auz::AUZ_CAPABILITY_INVALID,
    );
    // a principal create's token is never an identity-mapping one (another target and operation)
    let mut fx = Fx::std();
    let g = fx.reserve_class(A, 1, 2, fx.t0).unwrap().grant_id;
    let env = identity_env(
        A,
        &identity_claim(A, put),
        "token-principal-create-a",
        g,
        put_target(),
    );
    identity_deny(
        fx.admit_identity(&env, CARRIED, fx.t0),
        AdmitCheck::Capability,
        auz::AUZ_CAPABILITY_INVALID,
    );
    // a claim of another operation than the target's (b1)
    let mut fx = Fx::std();
    let g = fx.reserve_class(A, 1, 2, fx.t0).unwrap().grant_id;
    let env = identity_env(
        A,
        &identity_claim(A, op::LIST_IDENTITY_MAPPINGS),
        "token-identity-put-a",
        g,
        put_target(),
    );
    identity_deny(
        fx.admit_identity(&env, CARRIED, fx.t0),
        AdmitCheck::TokenBinding,
        auz::AUZ_CAPABILITY_INVALID,
    );
    // no carried guard set: step 6 refuses (fail closed)
    let mut fx = Fx::std();
    let g = fx.reserve_class(A, 1, 2, fx.t0).unwrap().grant_id;
    let env = identity_env(
        A,
        &identity_claim(A, put),
        "token-identity-put-a",
        g,
        put_target(),
    );
    identity_deny(
        fx.admit_identity(&env, None, fx.t0),
        AdmitCheck::Capability,
        auz::AUZ_DEPENDENCY_UNAVAILABLE,
    );
    // a namespace the peer is not authorized for is concealed before anything is read
    let mut fx = Fx::from(Spec {
        peer: vec![B],
        ..spec()
    });
    let env = identity_env(
        A,
        &identity_claim(A, put),
        "token-identity-put-a",
        1,
        put_target(),
    );
    identity_deny(
        fx.admit_identity(&env, CARRIED, fx.t0),
        AdmitCheck::Namespace,
        dm::DM_OWNERSHIP,
    );
}

#[cfg(feature = "data-path")]
mod after_admission {
    use super::*;
    use crate::exec::identity_mapping::{IdentityStore, serve};
    use nv_stx_cp_019_tikv_metadata::identity_admin::{
        DeleteIdentityMappingRequest, PutIdentityMappingRequest,
    };
    use nv_stx_errors::{NvStxError, err, md};
    use nv_stx_metadata::authority::IdentityMappingKey;
    use nv_stx_metadata::records::identity_mapping::{IdentityMapping, SubjectKind};
    use std::cell::RefCell;

    /// What CP-019 was asked, as the recording stand-in saw it.
    #[derive(Debug, PartialEq, Eq)]
    enum Call {
        Put {
            kind: SubjectKind,
            subject: [u8; 16],
            sid: Vec<u8>,
            valid_from_ms: u64,
            valid_until_ms: u64,
            commit_id: [u8; 16],
            op: Option<nv_stx_types::context::OperationCode>,
        },
        Get(SubjectKind, [u8; 16]),
        Delete(SubjectKind, [u8; 16], [u8; 16]),
        List(Option<IdentityMappingKey>, u32),
    }

    /// CP-019's calls, recorded; each answers the configured result.
    struct Recording {
        calls: RefCell<Vec<Call>>,
        refuse: Option<nv_stx_errors::ErrorCode>,
        found: bool,
    }

    impl Recording {
        fn new(refuse: Option<nv_stx_errors::ErrorCode>, found: bool) -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
                refuse,
                found,
            }
        }

        fn answer<T>(&self, t: T) -> Result<T, NvStxError> {
            match self.refuse {
                Some(c) => Err(NvStxError::builder(c).build()),
                None => Ok(t),
            }
        }
    }

    fn row(kind: SubjectKind, subject: [u8; 16], sid: &[u8], from: u64) -> IdentityMapping {
        IdentityMapping {
            subject_kind: u32::from(kind.code()),
            subject_id: subject.to_vec(),
            sid: sid.to_vec(),
            valid_from_ms: from,
            valid_until_ms: 0,
            admin: vec![0x08; 16],
            generation: 1,
        }
    }

    impl IdentityStore for Recording {
        fn put(&self, req: &PutIdentityMappingRequest<'_>) -> Result<IdentityMapping, NvStxError> {
            self.calls.borrow_mut().push(Call::Put {
                kind: req.kind,
                subject: req.subject,
                sid: req.sid.to_vec(),
                valid_from_ms: req.valid_from_ms,
                valid_until_ms: req.valid_until_ms,
                commit_id: *req.commit_id.as_bytes(),
                op: req.scope.operation(),
            });
            self.answer(row(req.kind, req.subject, req.sid, req.valid_from_ms))
        }

        fn get(
            &self,
            _: &MetadataScope,
            kind: SubjectKind,
            subject: [u8; 16],
        ) -> Result<Option<IdentityMapping>, NvStxError> {
            self.calls.borrow_mut().push(Call::Get(kind, subject));
            self.answer(
                self.found
                    .then(|| row(kind, subject, &SID_544, 1_762_905_600_123)),
            )
        }

        fn delete(&self, req: &DeleteIdentityMappingRequest<'_>) -> Result<(), NvStxError> {
            self.calls.borrow_mut().push(Call::Delete(
                req.kind,
                req.subject,
                *req.commit_id.as_bytes(),
            ));
            self.answer(())
        }

        fn list(
            &self,
            _: &MetadataScope,
            after: Option<IdentityMappingKey>,
            limit: u32,
        ) -> Result<(Vec<IdentityMapping>, bool), NvStxError> {
            self.calls.borrow_mut().push(Call::List(after, limit));
            self.answer((
                vec![
                    row(SubjectKind::Principal, [0x0F; 16], &SID_544, 5),
                    row(SubjectKind::Group, [0xD2; 16], &SID_544, 6),
                ],
                true,
            ))
        }
    }

    /// An admitted context's `IdentityAdmin` scope for `operation` in namespace A.
    fn scope_for(operation: nv_stx_types::context::OperationCode) -> MetadataScope {
        let mut fx = Fx::std();
        let g = fx.reserve_class(A, 1, 2, fx.t0).unwrap().grant_id;
        let (token, t) = if operation == op::LIST_IDENTITY_MAPPINGS {
            ("token-identity-list-a", list_target(256))
        } else {
            ("token-identity-put-a", put_target())
        };
        let env = identity_env(A, &identity_claim(A, operation), token, g, t);
        let a = fx.admit_identity(&env, CARRIED, fx.t0).expect("admitted");
        MetadataScope::for_identity_admin(&a.ctx).expect("an IdentityAdmin scope")
    }

    fn done(c: &px::Completed) -> &px::IdentityMappingDone {
        match c.outcome.as_ref().and_then(|o| o.kind.as_ref()) {
            Some(px::outcome::Kind::IdentityMapping(m)) => m,
            other => panic!("not an IdentityMappingDone: {other:?}"),
        }
    }

    /// ALLOW: a put reaches CP-019 with the target's subject and binary SID, a validity from the host clock to no end,
    /// a storage-minted commit and the scope's operation, and answers the stored row with that commit; the `Completed`
    /// passes the lb's validation. A get answers the stored row; a delete reaches CP-019 with a fresh commit and answers
    /// no row; a list passes the page size and cursor through and answers the page and its truncation flag.
    #[test]
    fn identity_mapping_operations_reach_cp019_and_answer_its_rows() {
        let store = Recording::new(None, true);
        let md = scope_for(op::PUT_IDENTITY_MAPPING);
        let c = serve(&md, Some(1_762_905_600_123), &put_target(), &store).expect("put");
        nv_stx_rpc::exec::validate_completed(&c, TargetKind::IdentityMapping, &[]).expect("valid");
        let d = done(&c);
        assert_eq!(d.mappings.len(), 1);
        assert_eq!(d.mappings[0].sid, SID_544.to_vec());
        assert_eq!(d.mappings[0].subject, vec![0x0F; 16]);
        assert_eq!(d.mappings[0].valid_from_ms, 1_762_905_600_123);
        assert_eq!(d.commit_id.len(), 16);
        let Call::Put {
            kind,
            subject,
            sid,
            valid_from_ms,
            valid_until_ms,
            commit_id,
            op: carried,
        } = store.calls.borrow_mut().remove(0)
        else {
            panic!("a put");
        };
        assert_eq!((kind, subject), (SubjectKind::Principal, [0x0F; 16]));
        assert_eq!(sid, SID_544.to_vec());
        assert_eq!((valid_from_ms, valid_until_ms), (1_762_905_600_123, 0));
        assert_eq!(commit_id.as_slice(), d.commit_id.as_slice());
        assert_eq!(carried, Some(op::PUT_IDENTITY_MAPPING));
        // get
        let mut get = put_target();
        get.op = px::IDENTITY_MAPPING_OP_GET;
        get.subject_kind = px::SUBJECT_KIND_GROUP;
        get.subject = vec![0xD2; 16];
        get.sid.clear();
        let c = serve(&md, None, &get, &store).expect("get");
        let d = done(&c);
        assert_eq!(d.mappings.len(), 1);
        assert!(d.commit_id.is_empty());
        assert_eq!(
            store.calls.borrow_mut().remove(0),
            Call::Get(SubjectKind::Group, [0xD2; 16])
        );
        // delete
        let mut del = get.clone();
        del.op = px::IDENTITY_MAPPING_OP_DELETE;
        let c = serve(&md, None, &del, &store).expect("delete");
        let d = done(&c);
        assert!(d.mappings.is_empty());
        let Call::Delete(kind, subject, commit) = store.calls.borrow_mut().remove(0) else {
            panic!("a delete");
        };
        assert_eq!((kind, subject), (SubjectKind::Group, [0xD2; 16]));
        assert_eq!(commit.as_slice(), d.commit_id.as_slice());
        // list, resuming after a group
        let mut list = list_target(2);
        list.subject_kind = px::SUBJECT_KIND_GROUP;
        list.subject = vec![0xD2; 16];
        let c = serve(&md, None, &list, &store).expect("list");
        nv_stx_rpc::exec::validate_completed(&c, TargetKind::IdentityMapping, &[]).expect("valid");
        let d = done(&c);
        assert_eq!(d.mappings.len(), 2);
        assert!(d.truncated && d.commit_id.is_empty());
        assert_eq!(
            store.calls.borrow_mut().remove(0),
            Call::List(
                Some(IdentityMappingKey {
                    kind: SubjectKind::Group,
                    subject: [0xD2; 16]
                }),
                2
            )
        );
    }

    /// DENY: CP-019's refusals pass through with their codes and the SEAM-08 status `engine_status` gives them
    /// (`AUZ_SID_IN_USE` FAILED, rendered 409 by the lb; a quorum loss AUTHORITY_UNAVAILABLE); an unmapped subject's get
    /// is the concealed not-found; a put with no clock writes nothing (`AUZ_TIME_UNTRUSTED`); a target outside its shape
    /// reaches nothing. PRESERVE on the same fixture: the found get answers its row.
    #[test]
    fn identity_mapping_refusals_map_and_write_nothing() {
        let md = scope_for(op::PUT_IDENTITY_MAPPING);
        let in_use = Recording::new(Some(auz::AUZ_SID_IN_USE), true);
        let e = serve(&md, Some(1), &put_target(), &in_use).expect_err("refused");
        assert_eq!(e.code(), auz::AUZ_SID_IN_USE);
        assert_eq!(crate::exec::put::engine_status(&e), RpcStatus::Failed);
        let quorum = Recording::new(Some(md::MD_QUORUM_UNAVAILABLE), true);
        let e = serve(&md, Some(1), &put_target(), &quorum).expect_err("refused");
        assert_eq!(
            crate::exec::put::engine_status(&e),
            RpcStatus::AuthorityUnavailable
        );
        let mut get = put_target();
        get.op = px::IDENTITY_MAPPING_OP_GET;
        get.sid.clear();
        let absent = Recording::new(None, false);
        let e = serve(&md, None, &get, &absent).expect_err("concealed");
        assert_eq!(e.code(), err::ERR_CONCEALED_NOT_FOUND);
        assert_eq!(crate::exec::put::engine_status(&e), RpcStatus::Failed);
        // no clock: no write reaches CP-019
        let store = Recording::new(None, true);
        let e = serve(&md, None, &put_target(), &store).expect_err("untrusted");
        assert_eq!(e.code(), auz::AUZ_TIME_UNTRUSTED);
        // a target outside its shape: an unknown op, an all-zero subject, a page above the bound
        let mut bad_op = put_target();
        bad_op.op = 9;
        let mut zero = put_target();
        zero.subject = vec![0; 16];
        for t in [bad_op, zero, list_target(257)] {
            let e = serve(&md, Some(1), &t, &store).expect_err("malformed");
            assert_eq!(e.code(), err::ERR_MALFORMED_MESSAGE);
        }
        assert!(store.calls.borrow().is_empty(), "nothing reached CP-019");
        // PRESERVE: the found get answers its row
        let found = Recording::new(None, true);
        assert_eq!(
            done(&serve(&md, None, &get, &found).unwrap())
                .mappings
                .len(),
            1
        );
    }
}
