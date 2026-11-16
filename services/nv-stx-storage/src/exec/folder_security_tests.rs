//! S4.7 (WP-D3-07): admission of a `FolderSecurity` `Dispatch` (SEAM-08 tag 13, SEAM-14 kind 13 target
//! `FolderSecurity`), both halves, and the operations after it (`folder_security::serve`) against a recording stand-in
//! for CP-019's `folder_admin` calls. A child of `exec::tests`, so it shares that file's fixture; the tokens come from
//! the same independent reference (`tools/fixture-ref/d91_dispatch_admission_ref.py`, `token-folder-*`).

use super::*;
use crate::exec::bucket::{BucketAdmitted, admit_folder_security};
use nv_stx_auth::capability::BucketAdminTarget;
use nv_stx_kernel::authority::op;
use nv_stx_metadata::authority::MetadataScope;

/// The lb's folder-security claim of `operation` in namespace `n`: no bucket, no object (the bucket name travels in
/// the target and CP-019 resolves it inside the namespace scope).
fn folder_claim(n: u8, operation: nv_stx_types::context::OperationCode) -> ContextClaim {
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

/// A self-relative descriptor with an owner (`S-1-5-32-544`) and nothing else, written as a literal (SEAM-14 §3.14
/// "Binary form (0.23)": revision 1, control `SE_SELF_RELATIVE`, owner at offset 20).
const SD_OWNER: [u8; 36] = [
    1, 0, 0x00, 0x80, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // header
    1, 2, 0, 0, 0, 0, 0, 5, 0x20, 0, 0, 0, 0x20, 0x02, 0, 0, // S-1-5-32-544
];

fn put_target() -> px::FolderSecurityTarget {
    px::FolderSecurityTarget {
        op: px::FOLDER_SECURITY_OP_PUT,
        bucket: b"photos".to_vec(),
        prefix: b"a/".to_vec(),
        descriptor: SD_OWNER.to_vec(),
    }
}

fn get_target() -> px::FolderSecurityTarget {
    px::FolderSecurityTarget {
        op: px::FOLDER_SECURITY_OP_GET,
        descriptor: Vec::new(),
        ..put_target()
    }
}

fn folder_env(
    n: u8,
    claim: &ContextClaim,
    token: &str,
    grant: u64,
    t: px::FolderSecurityTarget,
) -> proto::Envelope {
    let mut d = dispatch(claim, v(token), grant, true);
    d.transport = Some(plan(false));
    let code = match t.op {
        px::FOLDER_SECURITY_OP_PUT => nv_stx_rpc::exec::FOLDER_SECURITY_OPERATION_PUT,
        px::FOLDER_SECURITY_OP_GET => nv_stx_rpc::exec::FOLDER_SECURITY_OPERATION_GET,
        _ => nv_stx_rpc::exec::FOLDER_SECURITY_OPERATION_DELETE,
    };
    d.op = code.to_be_bytes().to_vec();
    d.target = Some(px::TargetIdentity {
        kind: Some(px::target_identity::Kind::FolderSecurity(t)),
    });
    wrap(n, 1, Body::Dispatch(d), nv_stx_rpc::exec::method::DISPATCH)
}

impl Fx {
    fn admit_folder(
        &mut self,
        env: &proto::Envelope,
        carried: Option<[u8; 16]>,
        at: Instant,
    ) -> Result<BucketAdmitted, Refused> {
        let req = validate_envelope(env, negotiated()).expect("structurally valid");
        let ExecRequest::Dispatch(d, kind) = req else {
            panic!("a Dispatch");
        };
        assert_eq!(kind, TargetKind::FolderSecurity);
        let Some(px::target_identity::Kind::FolderSecurity(t)) =
            d.target.as_ref().and_then(|t| t.kind.as_ref())
        else {
            panic!("a FolderSecurity target");
        };
        let live = self.live.clone();
        let source: AuthoritySource<'_> = live.as_deref().map(|l| l as &dyn ExecAuthority);
        admit_folder_security(&mut self.s, source, carried, env, d, t, at)
    }
}

const CARRIED: Option<[u8; 16]> = Some([0x11; 16]);

#[track_caller]
fn folder_deny(r: Result<BucketAdmitted, Refused>, check: AdmitCheck, code: ErrorCode) {
    let e = match r {
        Err(e) => e,
        Ok(a) => panic!("admitted: {a:?}"),
    };
    assert_eq!(e.check, check, "{e:?}");
    assert_eq!(e.error.code(), code, "{e:?}");
}

/// PRESERVE: the namespace owner's PutFolderSecurity and GetFolderSecurity tokens admit in their own namespace with a
/// context naming no bucket, and open a `FolderSecurityAdmin` metadata scope carrying the operation.
#[test]
fn folder_security_preserve_the_owner_token_admits_in_its_namespace() {
    for (operation, token, t) in [
        (op::PUT_FOLDER_SECURITY, "token-folder-put-a", put_target()),
        (op::GET_FOLDER_SECURITY, "token-folder-get-a", get_target()),
    ] {
        let mut fx = Fx::std();
        let g = fx.reserve_class(A, 1, 2, fx.t0).unwrap().grant_id;
        let env = folder_env(A, &folder_claim(A, operation), token, g, t);
        let a = fx.admit_folder(&env, CARRIED, fx.t0).expect("admitted");
        assert_eq!(a.ctx.operation(), operation);
        assert!(a.ctx.bucket().is_none() && a.ctx.object().is_none());
        assert_eq!(*a.ctx.scope(), ns(A));
        assert_eq!(
            a.capability.body().binding.target,
            BucketAdminTarget::FolderSecurity
        );
        let s =
            MetadataScope::for_folder_security_admin(&a.ctx).expect("a FolderSecurityAdmin scope");
        assert_eq!(s.operation(), Some(operation));
        // an identity-admin scope is never opened from a folder-security context
        assert!(MetadataScope::for_identity_admin(&a.ctx).is_err());
    }
}

/// DENY (paired with the preserve above, same fixture): another namespace's token in either direction; a get token
/// presented for a put (another operation); an identity-mapping token presented as a folder-security one (another
/// target); a claim of another operation; no carried guard set; a namespace the peer is not authorized for. Nothing is
/// admitted, so nothing is read or written.
#[test]
fn folder_security_deny_another_namespaces_or_operations_token() {
    let put = op::PUT_FOLDER_SECURITY;
    for (n, claim_op, token, carried, check, code) in [
        (
            A,
            put,
            "token-folder-put-b",
            CARRIED,
            AdmitCheck::Capability,
            auz::AUZ_CAPABILITY_INVALID,
        ),
        (
            B,
            put,
            "token-folder-put-a",
            CARRIED,
            AdmitCheck::Capability,
            auz::AUZ_CAPABILITY_INVALID,
        ),
        // a get's token for a put (step 5 compares the operation)
        (
            A,
            put,
            "token-folder-get-a",
            CARRIED,
            AdmitCheck::Capability,
            auz::AUZ_CAPABILITY_INVALID,
        ),
        // an identity-mapping token is never a folder-security one (another target and operation)
        (
            A,
            put,
            "token-identity-put-a",
            CARRIED,
            AdmitCheck::Capability,
            auz::AUZ_CAPABILITY_INVALID,
        ),
        // a claim of another operation than the target's (b1)
        (
            A,
            op::GET_FOLDER_SECURITY,
            "token-folder-put-a",
            CARRIED,
            AdmitCheck::TokenBinding,
            auz::AUZ_CAPABILITY_INVALID,
        ),
        // no carried guard set: step 6 refuses (fail closed)
        (
            A,
            put,
            "token-folder-put-a",
            None,
            AdmitCheck::Capability,
            auz::AUZ_DEPENDENCY_UNAVAILABLE,
        ),
    ] {
        let mut fx = Fx::std();
        let g = fx.reserve_class(n, 1, 2, fx.t0).unwrap().grant_id;
        let env = folder_env(n, &folder_claim(n, claim_op), token, g, put_target());
        folder_deny(fx.admit_folder(&env, carried, fx.t0), check, code);
    }
    // a namespace the peer is not authorized for is concealed before anything is read
    let mut fx = Fx::from(Spec {
        peer: vec![B],
        ..spec()
    });
    let env = folder_env(
        A,
        &folder_claim(A, put),
        "token-folder-put-a",
        1,
        put_target(),
    );
    folder_deny(
        fx.admit_folder(&env, CARRIED, fx.t0),
        AdmitCheck::Namespace,
        dm::DM_OWNERSHIP,
    );
}

#[cfg(feature = "data-path")]
mod after_admission {
    use super::*;
    use crate::exec::folder_security::{FolderStore, serve};
    use nv_stx_cp_019_tikv_metadata::folder_admin::{
        DeleteFolderSecurityRequest, PutFolderSecurityRequest, StoredFolderSecurity,
    };
    use nv_stx_errors::{NvStxError, err, md};
    use nv_stx_metadata::records::folder_security::{
        FolderSecurity, MAX_DESCRIPTOR_BYTES, SecurityDescriptorBody,
    };
    use std::cell::RefCell;

    /// What CP-019 was asked, as the recording stand-in saw it.
    #[derive(Debug, PartialEq, Eq)]
    enum Call {
        Put {
            bucket: Vec<u8>,
            prefix: Vec<u8>,
            canonical: Vec<u8>,
            descriptor: [u8; 16],
            commit_id: [u8; 16],
            op: Option<nv_stx_types::context::OperationCode>,
        },
        Get(Vec<u8>, Vec<u8>),
        Delete(Vec<u8>, Vec<u8>, [u8; 16]),
    }

    /// CP-019's calls, recorded; each answers the configured result.
    struct Recording {
        calls: RefCell<Vec<Call>>,
        refuse: Option<nv_stx_errors::ErrorCode>,
        found: bool,
        /// (S4.7 folder ACL slice A) Each writer drain's commit timestamp, in order.
        drains: RefCell<Vec<u64>>,
    }

    impl Recording {
        fn new(refuse: Option<nv_stx_errors::ErrorCode>, found: bool) -> Self {
            Self {
                calls: RefCell::new(Vec::new()),
                refuse,
                found,
                drains: RefCell::new(Vec::new()),
            }
        }

        fn answer<T>(&self, t: T) -> Result<T, NvStxError> {
            match self.refuse {
                Some(c) => Err(NvStxError::builder(c).build()),
                None => Ok(t),
            }
        }
    }

    fn stored(descriptor: [u8; 16], canonical: &[u8]) -> StoredFolderSecurity {
        StoredFolderSecurity {
            folder: FolderSecurity {
                descriptor_id: descriptor.to_vec(),
                descriptor_generation: 2,
                guard_generation: 3,
            },
            descriptor: SecurityDescriptorBody {
                descriptor_id: descriptor.to_vec(),
                generation: 2,
                canonical: canonical.to_vec(),
            },
        }
    }

    impl FolderStore for Recording {
        fn put(
            &self,
            req: &PutFolderSecurityRequest<'_>,
        ) -> Result<(StoredFolderSecurity, Option<u64>), NvStxError> {
            let descriptor = *req.new_descriptor.as_bytes();
            self.calls.borrow_mut().push(Call::Put {
                bucket: req.bucket_name.to_vec(),
                prefix: req.prefix.to_vec(),
                canonical: req.canonical.to_vec(),
                descriptor,
                commit_id: *req.commit_id.as_bytes(),
                op: req.scope.operation(),
            });
            self.answer((stored(descriptor, req.canonical), Some(PUT_TS)))
        }

        fn get(
            &self,
            _: &MetadataScope,
            bucket_name: &[u8],
            prefix: &[u8],
        ) -> Result<Option<StoredFolderSecurity>, NvStxError> {
            self.calls
                .borrow_mut()
                .push(Call::Get(bucket_name.to_vec(), prefix.to_vec()));
            self.answer(self.found.then(|| stored([0xD7; 16], &SD_OWNER)))
        }

        fn delete(&self, req: &DeleteFolderSecurityRequest<'_>) -> Result<u64, NvStxError> {
            self.calls.borrow_mut().push(Call::Delete(
                req.bucket_name.to_vec(),
                req.prefix.to_vec(),
                *req.commit_id.as_bytes(),
            ));
            self.answer(DELETE_TS)
        }

        fn drain_writers_before(&self, commit_ts: u64, _: Deadline) -> Result<(), NvStxError> {
            self.drains.borrow_mut().push(commit_ts);
            Ok(())
        }
    }

    /// The commit timestamps the recording stand-in answers.
    const PUT_TS: u64 = 400;
    const DELETE_TS: u64 = 500;

    /// An admitted context's `FolderSecurityAdmin` scope for `operation` in namespace A.
    fn scope_for(operation: nv_stx_types::context::OperationCode) -> MetadataScope {
        let mut fx = Fx::std();
        let g = fx.reserve_class(A, 1, 2, fx.t0).unwrap().grant_id;
        let (token, t) = if operation == op::GET_FOLDER_SECURITY {
            ("token-folder-get-a", get_target())
        } else {
            ("token-folder-put-a", put_target())
        };
        let env = folder_env(A, &folder_claim(A, operation), token, g, t);
        let a = fx.admit_folder(&env, CARRIED, fx.t0).expect("admitted");
        MetadataScope::for_folder_security_admin(&a.ctx).expect("a FolderSecurityAdmin scope")
    }

    fn done(c: &px::Completed) -> &px::FolderSecurityDone {
        match c.outcome.as_ref().and_then(|o| o.kind.as_ref()) {
            Some(px::outcome::Kind::FolderSecurity(m)) => m,
            other => panic!("not a FolderSecurityDone: {other:?}"),
        }
    }

    /// ALLOW: a put reaches CP-019 with the target's bucket name and prefix, the descriptor's canonical bytes, a
    /// storage-minted descriptor ID and commit and the scope's operation, and answers the stored generations (no bytes)
    /// with that commit; the `Completed` passes the lb's validation. A get answers the stored bytes and generations; a
    /// delete reaches CP-019 with a fresh commit and answers no generations.
    #[test]
    fn folder_security_operations_reach_cp019_and_answer_its_rows() {
        let store = Recording::new(None, true);
        let md = scope_for(op::PUT_FOLDER_SECURITY);
        let c = serve(&md, &put_target(), &store).expect("put");
        nv_stx_rpc::exec::validate_completed(&c, TargetKind::FolderSecurity, &[]).expect("valid");
        let d = done(&c);
        assert!(d.descriptor.is_empty());
        assert_eq!((d.descriptor_generation, d.guard_generation), (2, 3));
        assert_eq!(d.commit_id.len(), 16);
        let Call::Put {
            bucket,
            prefix,
            canonical,
            descriptor,
            commit_id,
            op: carried,
        } = store.calls.borrow_mut().remove(0)
        else {
            panic!("a put");
        };
        assert_eq!(
            (bucket.as_slice(), prefix.as_slice()),
            (&b"photos"[..], &b"a/"[..])
        );
        assert_eq!(canonical, SD_OWNER.to_vec());
        assert_ne!(descriptor, [0; 16], "a minted descriptor ID");
        assert_eq!(commit_id.as_slice(), d.commit_id.as_slice());
        assert_eq!(carried, Some(op::PUT_FOLDER_SECURITY));
        // a second put mints another descriptor ID and commit (never the request's, never reused)
        serve(&md, &put_target(), &store).expect("put");
        let Call::Put {
            descriptor: second,
            commit_id: second_commit,
            ..
        } = store.calls.borrow_mut().remove(0)
        else {
            panic!("a put");
        };
        assert_ne!(second, descriptor);
        assert_ne!(second_commit, commit_id);
        // get
        let c = serve(&md, &get_target(), &store).expect("get");
        nv_stx_rpc::exec::validate_completed(&c, TargetKind::FolderSecurity, &[]).expect("valid");
        let d = done(&c);
        assert_eq!(d.descriptor, SD_OWNER.to_vec());
        assert_eq!((d.descriptor_generation, d.guard_generation), (2, 3));
        assert!(d.commit_id.is_empty());
        assert_eq!(
            store.calls.borrow_mut().remove(0),
            Call::Get(b"photos".to_vec(), b"a/".to_vec())
        );
        // delete
        let mut del = get_target();
        del.op = px::FOLDER_SECURITY_OP_DELETE;
        let c = serve(&md, &del, &store).expect("delete");
        nv_stx_rpc::exec::validate_completed(&c, TargetKind::FolderSecurity, &[]).expect("valid");
        let d = done(&c);
        assert!(d.descriptor.is_empty());
        assert_eq!((d.descriptor_generation, d.guard_generation), (0, 0));
        let Call::Delete(bucket, prefix, commit) = store.calls.borrow_mut().remove(0) else {
            panic!("a delete");
        };
        assert_eq!((bucket, prefix), (b"photos".to_vec(), b"a/".to_vec()));
        assert_eq!(commit.as_slice(), d.commit_id.as_slice());
    }

    /// DENY: a descriptor the SEAM-14 0.23 codec refuses (another revision; an unsupported control bit; a trailing
    /// byte), an empty one and one past 60 KiB are `AUZ_DESCRIPTOR_UNSUPPORTED` with nothing written and the target's
    /// bytes untouched; CP-019's refusals pass through with their codes and statuses; an absent record's get is the
    /// concealed not-found; a target outside its shape reaches nothing. PRESERVE on the same fixture: the owner-only
    /// descriptor is written and the found get answers its bytes.
    #[test]
    fn folder_security_refusals_map_and_write_nothing() {
        let md = scope_for(op::PUT_FOLDER_SECURITY);
        let store = Recording::new(None, true);
        let mut revision = SD_OWNER.to_vec();
        revision[0] = 2;
        let mut control = SD_OWNER.to_vec();
        control[3] |= 0x01; // an unsupported control bit, never cleared
        let mut trailing = SD_OWNER.to_vec();
        trailing.push(0);
        let mut big = SD_OWNER.to_vec();
        big.resize(MAX_DESCRIPTOR_BYTES + 1, 0);
        for bytes in [revision, control, trailing, Vec::new(), big] {
            let mut t = put_target();
            t.descriptor = bytes.clone();
            let e = serve(&md, &t, &store).expect_err("unsupported");
            assert_eq!(e.code(), auz::AUZ_DESCRIPTOR_UNSUPPORTED);
            assert_eq!(t.descriptor, bytes, "the input is untouched");
        }
        assert!(store.calls.borrow().is_empty(), "nothing reached CP-019");
        // CP-019's refusals pass through
        let quorum = Recording::new(Some(md::MD_QUORUM_UNAVAILABLE), true);
        let e = serve(&md, &put_target(), &quorum).expect_err("refused");
        assert_eq!(
            crate::exec::put::engine_status(&e),
            RpcStatus::AuthorityUnavailable
        );
        let bound = Recording::new(Some(md::MD_BOUND_EXCEEDED), true);
        let e = serve(&md, &put_target(), &bound).expect_err("refused");
        assert_eq!(e.code(), md::MD_BOUND_EXCEEDED);
        let absent = Recording::new(None, false);
        let e = serve(&md, &get_target(), &absent).expect_err("concealed");
        assert_eq!(e.code(), err::ERR_CONCEALED_NOT_FOUND);
        assert_eq!(crate::exec::put::engine_status(&e), RpcStatus::Failed);
        // a target outside its shape: an unknown op, an empty prefix or bucket, a get or delete carrying bytes
        let mut bad_op = put_target();
        bad_op.op = 9;
        let mut no_prefix = put_target();
        no_prefix.prefix.clear();
        let mut no_bucket = put_target();
        no_bucket.bucket.clear();
        let mut get_bytes = get_target();
        get_bytes.descriptor = SD_OWNER.to_vec();
        let mut del_bytes = get_bytes.clone();
        del_bytes.op = px::FOLDER_SECURITY_OP_DELETE;
        let store = Recording::new(None, true);
        for t in [bad_op, no_prefix, no_bucket, get_bytes, del_bytes] {
            let e = serve(&md, &t, &store).expect_err("malformed");
            assert_eq!(e.code(), err::ERR_MALFORMED_MESSAGE);
        }
        assert!(store.calls.borrow().is_empty(), "nothing reached CP-019");
        // PRESERVE: the supported descriptor is written
        serve(&md, &put_target(), &store).expect("put");
        let found = Recording::new(None, true);
        assert_eq!(
            done(&serve(&md, &get_target(), &found).unwrap()).descriptor,
            SD_OWNER.to_vec()
        );
    }

    /// The three layers' 60 KiB bounds are one number: CP-021's declared-length refusal, the rpc target's and done's
    /// bound and MD's decode bound (the XO's ruling; SEAM-14's 64 KiB is the docs PR's to settle).
    #[test]
    fn folder_security_descriptor_bounds_agree() {
        assert_eq!(MAX_DESCRIPTOR_BYTES, 61_440);
        assert_eq!(px::FOLDER_SECURITY_DESCRIPTOR_MAX, MAX_DESCRIPTOR_BYTES);
        // checked at compile time: the stored bound never exceeds what SEAM-14's codec accepts
        const _: () = assert!(MAX_DESCRIPTOR_BYTES <= nv_stx_auth::windows::MAX_DESCRIPTOR_LEN);
    }

    /// (S4.7 folder ACL slice A) A writer drain over an "open guarded DELETE": a DELETE transaction of this broker that
    /// started at `started` (before the change) and stays open until the test closes it; the drain answers once no such
    /// writer started before the change's commit timestamp is open, and `MD_DEADLINE` (effect `committed`) at the
    /// deadline, as CP-019's `BrokerLease::drain_writers_before` does (its own tests,
    /// `g2_deny_a_policy_change_waits_for_a_publication_that_started_before_it`).
    struct OpenDelete {
        started: u64,
        open: std::sync::atomic::AtomicBool,
        put_ts: Option<u64>,
        drains: std::sync::Mutex<Vec<u64>>,
    }

    impl FolderStore for OpenDelete {
        fn put(
            &self,
            req: &PutFolderSecurityRequest<'_>,
        ) -> Result<(StoredFolderSecurity, Option<u64>), NvStxError> {
            Ok((
                stored(*req.new_descriptor.as_bytes(), req.canonical),
                self.put_ts,
            ))
        }

        fn get(
            &self,
            _: &MetadataScope,
            _: &[u8],
            _: &[u8],
        ) -> Result<Option<StoredFolderSecurity>, NvStxError> {
            Ok(None)
        }

        fn delete(&self, _: &DeleteFolderSecurityRequest<'_>) -> Result<u64, NvStxError> {
            Ok(DELETE_TS)
        }

        fn drain_writers_before(
            &self,
            commit_ts: u64,
            deadline: Deadline,
        ) -> Result<(), NvStxError> {
            self.drains.lock().unwrap().push(commit_ts);
            // as CP-019's: 0 (no timestamp to place the change) waits for every writer
            let below = if commit_ts == 0 { u64::MAX } else { commit_ts };
            while self.started < below && self.open.load(std::sync::atomic::Ordering::SeqCst) {
                if deadline.remaining(Instant::now()).is_none() {
                    return Err(NvStxError::builder(md::MD_DEADLINE)
                        .effect(nv_stx_errors::Effect::Committed)
                        .build());
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Ok(())
        }
    }

    fn open_delete(put_ts: Option<u64>) -> OpenDelete {
        OpenDelete {
            started: 300,
            open: std::sync::atomic::AtomicBool::new(true),
            put_ts,
            drains: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// (S4.7 folder ACL slice A, SEAM-05 G2 OD-IO-05 option 2, as a bucket-policy change)
    /// - DENY: a folder put that committed is not answered while a guarded DELETE that started before its commit is
    ///   open: it answers only after the DELETE ended (the drain ran with the put's commit timestamp), and a DELETE
    ///   still open at the deadline is `MD_DEADLINE`, never a success. A folder delete waits the same way.
    /// - DENY (pilot review M1): a put of the bytes already stored, a client's retry after an `MD_DEADLINE`, committed
    ///   nothing yet still waits for every open writer (drain at 0) before it answers, so the retry never acknowledges
    ///   the change while the old-descriptor DELETE is open.
    /// - ALLOW: once that DELETE ends, the retry answers; the recording stand-in's put and delete each drain at their own
    ///   commit timestamp.
    #[test]
    fn s47_folder_delete_a_folder_put_waits_for_an_open_guarded_delete() {
        let md = scope_for(op::PUT_FOLDER_SECURITY);
        for target in [put_target(), {
            let mut t = get_target();
            t.op = px::FOLDER_SECURITY_OP_DELETE;
            t
        }] {
            let store = open_delete(Some(PUT_TS));
            let started = Instant::now();
            let answered = std::thread::scope(|s| {
                s.spawn(|| {
                    std::thread::sleep(Duration::from_millis(150));
                    store.open.store(false, std::sync::atomic::Ordering::SeqCst);
                });
                serve(&md, &target, &store)
            });
            answered.expect("answered once the DELETE ended");
            assert!(
                started.elapsed() >= Duration::from_millis(150),
                "op {}: answered while the DELETE was open",
                target.op
            );
            let want = if target.op == px::FOLDER_SECURITY_OP_PUT {
                PUT_TS
            } else {
                DELETE_TS
            };
            assert_eq!(*store.drains.lock().unwrap(), vec![want]);
        }
        // DENY: the DELETE never ends before the scope's deadline (the admitted context's, 5 s): the committed change is
        // not answered as a success
        let stuck = open_delete(Some(PUT_TS));
        let e = serve(&md, &put_target(), &stuck).expect_err("not drained");
        assert_eq!(e.code(), md::MD_DEADLINE);
        // DENY (M1): the bytes already stored (the retry after that MD_DEADLINE): nothing committed, yet it drains every
        // open writer (0) and is not answered while the DELETE is open; a DELETE that never ends is MD_DEADLINE again
        let stuck_retry = open_delete(None);
        let e = serve(&md, &put_target(), &stuck_retry).expect_err("retry not drained");
        assert_eq!(e.code(), md::MD_DEADLINE);
        assert_eq!(*stuck_retry.drains.lock().unwrap(), vec![0]);
        // ALLOW: the same retry answers once the DELETE ended
        let unchanged = open_delete(None);
        // a fresh admitted context: the stuck cases above spent the first one's deadline
        let md = scope_for(op::PUT_FOLDER_SECURITY);
        let started = Instant::now();
        let answered = std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(Duration::from_millis(150));
                unchanged
                    .open
                    .store(false, std::sync::atomic::Ordering::SeqCst);
            });
            serve(&md, &put_target(), &unchanged)
        });
        answered.expect("retry answered once the DELETE ended");
        assert!(started.elapsed() >= Duration::from_millis(150));
        assert_eq!(*unchanged.drains.lock().unwrap(), vec![0]);
        // the recording stand-in: each committed change drains at its own commit timestamp
        let store = Recording::new(None, true);
        serve(&md, &put_target(), &store).expect("put");
        let mut del = get_target();
        del.op = px::FOLDER_SECURITY_OP_DELETE;
        serve(&md, &del, &store).expect("delete");
        assert_eq!(*store.drains.borrow(), vec![PUT_TS, DELETE_TS]);
    }
}
