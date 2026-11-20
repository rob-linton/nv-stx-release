//! S2.7 3e, the request paths: a PutObject, a CompleteMultipartUpload and a GET on a resolving host, through the
//! production functions the exec server calls (`then_put_resolved`, `complete_pre_publish_resolved`,
//! `get_admit_resolved`) over in-memory binding records, the real release-tree reader and the resolver's test launcher.

use super::*;
use crate::exec::audit_sealer::run_tests::{Mem, block_on};
use crate::exec::put_admit::{
    complete_pre_publish_resolved, complete_pre_publish_resolved_audited, create_upload_resolved,
    get_admit_resolved, then_put_resolved, then_put_resolved_audited,
};
use crate::exec::resolver::Resolver;
use crate::exec::resolver::tests::{Answer, Launches, resolver};
use crate::releases::tests::{Plugin, WORKER, scratch};
use nv_stx_extension_api::dispatch::{CandidateView, PrePublishOutcome};
use nv_stx_kernel::authority::AuthenticatedNamespaceAuthority;
use nv_stx_metadata::authority::{
    MetadataScope, PluginBindingKey, Record, RecordKey, ScopePurpose,
};
use nv_stx_metadata::records::plugin_binding::{
    BindingSetHead, DesiredState, EffectiveState, HookMode, PluginBinding, Subscription,
};
use nv_stx_types::id::BindingId;

/// A PUT context for bucket `bucket` of namespace `n` of tenant `t` (the lb's kernel mints it, as `put_ctx` does).
fn ctx_of(t: u8, n: u8, bucket: u8) -> Arc<RequestContext> {
    let scope = NamespaceScope {
        tenant: tid(t),
        namespace: tid(n),
    };
    let mut who = principal(0x08);
    who.home = PrincipalHome::Tenant(tid(t));
    let authority = AuthenticatedNamespaceAuthority::for_test(
        scope,
        Some(endpoint()),
        who,
        profile(),
        PolicyGeneration::new(4).unwrap(),
        StorageFormatVersion(1),
        NamespaceEpoch::new(1).unwrap(),
    );
    let parts = RequestParts {
        request_id: tid(REQUEST),
        target_scope: scope,
        operation: OperationCode(21),
        access: AccessClass::Write,
        bucket: Some(OwnedBucket {
            scope: BucketScope {
                ns: scope,
                bucket: tid(bucket),
            },
            context: bucket_ctx(bucket),
        }),
        object: Some(ObjectTarget::Unresolved {
            key: ObjectKey::from_wire_bytes(KEY).unwrap(),
            selector: PublicVersionSelector::Current,
        }),
        authorized_range: None,
        writer: None,
        placement: None,
        deadline: Deadline::after(Instant::now(), Duration::from_secs(5)),
    };
    mint_request_context(&authority, &lb_service(), parts).unwrap()
}

/// An active binding `n` of bucket `bucket` pinned to `release`, subscribed to `hooks` (each in its catalogue mode),
/// `required` as given.
fn binding(n: u8, bucket: u8, release: [u8; 32], hooks: &[u32], required: bool) -> PluginBinding {
    PluginBinding {
        binding_id: vec![n; 16],
        generation: 1,
        bucket_id: raw(bucket).to_vec(),
        installation_id: vec![0x55; 16],
        installation_generation: 1,
        release_digest: release.to_vec(),
        schema_digest: vec![0xCD; 32],
        desired_state: DesiredState::Enabled as i32,
        disable_mode: 0,
        effective_state: EffectiveState::Active as i32,
        reason: 0,
        subscriptions: hooks
            .iter()
            .map(|h| Subscription {
                hook: *h,
                // the catalogue's mode: put.inspect is streaming only, the metadata gates sync
                mode: if *h == INSPECT {
                    HookMode::Streaming
                } else {
                    HookMode::Sync
                } as i32,
                required,
                deadline_ms: 2_000,
            })
            .collect(),
        order: u32::from(n),
        settings: Some(br#"{"mode":"enforce"}"#.to_vec()),
        output: None,
        created_by: None,
    }
}

/// Seeds `mem` with `ctx`'s bucket's head row and `bindings`, under `ctx`'s own scope (so another tenant's or
/// namespace's scope never reads them).
fn seed(mem: &Mem, ctx: &RequestContext, bucket: u8, bindings: &[PluginBinding]) {
    let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap();
    let mut head = Vec::new();
    BindingSetHead {
        binding_set_generation: 1,
    }
    .encode_body(&mut head)
    .unwrap();
    let b = tid(bucket);
    mem.rows
        .lock()
        .unwrap()
        .insert(PluginBindingKey::head(b).encode(&scope).unwrap(), (1, head));
    for pb in bindings {
        let mut body = Vec::new();
        pb.encode_body(&mut body).unwrap();
        let id = <[u8; 16]>::try_from(pb.binding_id.as_slice()).unwrap();
        let k = PluginBindingKey::binding(b, BindingId::from_bytes(id).unwrap(), pb.generation)
            .unwrap();
        mem.rows
            .lock()
            .unwrap()
            .insert(k.encode(&scope).unwrap(), (1, body));
    }
}

const PUT: u32 = 1;
const INSPECT: u32 = 2;
const PRE: u32 = 6;
const GET: u32 = 9;

/// `then_put_resolved` for `ctx` and `t`: `Ok(Some(pre))` when `put` ran with a pre-publish gate, `Ok(None)` without.
fn put(
    r: &Resolver,
    mem: &Mem,
    ctx: &RequestContext,
    t: &px::PutTarget,
) -> Result<Option<crate::exec::pre_publish::PrePublishGate>, (RpcStatus, nv_stx_errors::ErrorCode)>
{
    then_put_resolved(r, mem, |f| block_on(f), ctx, 1, t, |g| g.pre_publish)
}

fn candidate<'a>(md: &'a [(&'a [u8], &'a [u8])]) -> CandidateView<'a> {
    CandidateView {
        bucket: b"b",
        key: b"k",
        size: 3,
        content_type: b"text/csv",
        user_metadata: md,
    }
}

fn launched(l: &Launches) -> Vec<([u8; 16], [u8; 32])> {
    l.lock()
        .unwrap()
        .iter()
        .map(|(_, k, _)| (k.binding, k.digest))
        .collect()
}

/// ALLOW and DENY through the bound worker's put.admit: an installed release, a bucket binding of it to put.admit and
/// object.pre-publish; a PUT with `dataset-id` passes put.admit and gets the binding's worker as its W5 gate (which
/// publishes it), one without is vetoed before `put` runs (`EXT_HOOK_DENIED`). One launch, with the binding's
/// key and settings.
#[test]
fn s27_3e_a_bound_put_is_allowed_or_denied_by_its_bindings_worker() {
    let root = scratch("e2e-put");
    let release = Plugin::new(WORKER).install(&root);
    let (r, launches) = resolver(&root, 2, Answer::Policy);
    let ctx = put_ctx();
    let mem = Mem::default();
    seed(
        &mem,
        &ctx,
        BUCKET,
        &[binding(1, BUCKET, release, &[PUT, PRE], true)],
    );
    let pre = put(&r, &mem, &ctx, &target(true))
        .unwrap()
        .expect("the binding's pre-publish gate is installed");
    assert_eq!((pre.package, pre.optional), (release, false));
    let hook = HookId::from_name("object.pre-publish").unwrap();
    let ds: [(&[u8], &[u8]); 1] = [(b"dataset-id", b"ds-1")];
    assert!(matches!(
        pre.gate
            .pre_publish(&ctx, hook, candidate(&ds), Duration::from_secs(2)),
        Ok(PrePublishOutcome::Publish { .. })
    ));
    assert!(matches!(
        pre.gate
            .pre_publish(&ctx, hook, candidate(&[]), Duration::from_secs(2)),
        Ok(PrePublishOutcome::Deny { .. })
    ));
    let mut ran = false;
    let denied = then_put_resolved(
        &r,
        &mem,
        |f| block_on(f),
        &ctx,
        1,
        &target(false),
        |_| {
            ran = true;
        },
    );
    assert_eq!(
        denied,
        Err((RpcStatus::Failed, nv_stx_errors::ext::EXT_HOOK_DENIED))
    );
    assert!(!ran, "a vetoed PUT never reaches the PUT arm");
    assert_eq!(launched(&launches), vec![([1; 16], release)]);
    assert_eq!(
        launches.lock().unwrap()[0].2,
        br#"{"mode":"enforce"}"#.to_vec()
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// The window `bytes` of a whole 3-byte-or-more PUT, as storage shows it at W2.
fn window(bytes: &[u8]) -> nv_stx_extension_api::dispatch::WindowView<'_> {
    nv_stx_extension_api::dispatch::WindowView {
        bucket: b"b",
        key: b"k",
        size: bytes.len() as u64,
        content_type: b"application/x-ndjson",
        user_metadata: &[],
        offset: 0,
        eos: true,
        bytes,
        sha256: crate::releases::sha256(bytes),
    }
}

/// S3.8 (WP-D2-08 inspect-body on the product route). ALLOW: a bucket binding subscribed to put.inspect installs its
/// own worker as the PUT's required put.inspect gate, launched once with the binding's key and settings, and a window
/// the worker accepts continues. DENY: a window it rejects is vetoed (the PUT arm then abandons the PUT before staging,
/// `put_inspect_w2`); a bucket whose binding does not subscribe put.inspect, or an unbound one, installs none.
#[test]
fn s3_8_a_bound_put_inspect_runs_on_its_bindings_worker_with_its_settings() {
    let root = scratch("e2e-inspect");
    let release = Plugin::new(WORKER).install(&root);
    let (r, launches) = resolver(&root, 2, Answer::Policy);
    let ctx = put_ctx();
    let mem = Mem::default();
    seed(
        &mem,
        &ctx,
        BUCKET,
        &[binding(1, BUCKET, release, &[INSPECT], true)],
    );
    let g = then_put_resolved(&r, &mem, |f| block_on(f), &ctx, 1, &target(false), |g| g).unwrap();
    assert!(g.pre_publish.is_none(), "no pre-publish subscription");
    let inspect = g
        .put_inspect
        .expect("the binding's put.inspect gate is installed");
    assert_eq!((inspect.package, inspect.optional), (release, false));
    let hook = HookId::from_name("put.inspect").unwrap();
    let ask = |bytes: &[u8]| {
        inspect
            .gate
            .inspect_window(&ctx, hook, window(bytes), Duration::from_secs(2))
    };
    // ALLOW
    assert_eq!(
        ask(b"{\"dataset-id\":\"ds-1\"}\n"),
        Ok(GateOutcome::Continue)
    );
    // DENY
    assert!(matches!(
        ask(b"{\"classification\":\"public\"}\n"),
        Ok(GateOutcome::Deny { .. })
    ));
    assert_eq!(launched(&launches), vec![([1; 16], release)]);
    assert_eq!(
        launches.lock().unwrap()[0].2,
        br#"{"mode":"enforce"}"#.to_vec()
    );
    // no put.inspect subscription, or no records: no gate
    for bindings in [&[binding(1, BUCKET, release, &[PUT, PRE], true)][..], &[]] {
        let mem = Mem::default();
        if !bindings.is_empty() {
            seed(&mem, &ctx, BUCKET, bindings);
        }
        let g =
            then_put_resolved(&r, &mem, |f| block_on(f), &ctx, 1, &target(true), |g| g).unwrap();
        assert!(g.put_inspect.is_none());
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// INV-EXT-38: an unbound bucket (no records), and a bucket whose head row names no binding, take the empty plan: the
/// PUT runs with no gate, and nothing is resolved or launched.
#[test]
fn s27_3e_an_unbound_bucket_takes_the_empty_plan_with_no_launch() {
    let root = scratch("e2e-empty");
    let (r, launches) = resolver(&root, 1, Answer::Policy);
    let ctx = put_ctx();
    let mem = Mem::default();
    assert_eq!(
        put(&r, &mem, &ctx, &target(false)).map(|p| p.is_none()),
        Ok(true)
    );
    seed(&mem, &ctx, BUCKET, &[]);
    assert_eq!(
        put(&r, &mem, &ctx, &target(false)).map(|p| p.is_none()),
        Ok(true)
    );
    assert_eq!(
        get_admit_resolved(
            &r,
            &mem,
            |f| block_on(f),
            &ctx,
            1,
            MetadataView {
                content_type: b"",
                user_metadata: &[],
            }
        ),
        Ok(())
    );
    assert!(launches.lock().unwrap().is_empty());
    assert!(r.slots_in_use().is_empty());
    let _ = std::fs::remove_dir_all(&root);
}

/// DENY: a binding whose release is not on this node refuses the PUT `EXT_PROVIDER_MISSING` before `put` runs, and
/// one whose tree carries another manifest refuses it `EXT_PROVIDER_UNAVAILABLE`; nothing is launched.
#[test]
fn s27_3e_a_bound_put_whose_release_is_missing_or_mismatched_is_refused() {
    let root = scratch("e2e-missing");
    let (r, launches) = resolver(&root, 1, Answer::Policy);
    let ctx = put_ctx();
    let mem = Mem::default();
    seed(
        &mem,
        &ctx,
        BUCKET,
        &[binding(1, BUCKET, [0x42; 32], &[PUT], true)],
    );
    assert_eq!(
        put(&r, &mem, &ctx, &target(true)).map(|p| p.is_some()),
        Err((RpcStatus::Failed, nv_stx_errors::ext::EXT_PROVIDER_MISSING))
    );
    // the pinned release's tree holds another manifest (B2: its bytes are not the pin)
    let p = Plugin::new(WORKER);
    let release = p.install(&root);
    let m = root
        .join(crate::releases::hex(&release))
        .join(crate::releases::MANIFEST);
    std::fs::set_permissions(
        &m,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o644),
    )
    .unwrap();
    std::fs::write(&m, b"{}").unwrap();
    let mem = Mem::default();
    seed(
        &mem,
        &ctx,
        BUCKET,
        &[binding(2, BUCKET, release, &[PUT], true)],
    );
    assert_eq!(
        put(&r, &mem, &ctx, &target(true)).map(|p| p.is_some()),
        Err((
            RpcStatus::Failed,
            nv_stx_errors::ext::EXT_PROVIDER_UNAVAILABLE
        ))
    );
    assert!(launches.lock().unwrap().is_empty());
    let _ = std::fs::remove_dir_all(&root);
}

/// Tenancy: tenant A's bucket is bound to A's release, tenant B's bucket to B's. A's PUT runs only A's binding and
/// release, B's only B's (each scope reads only its own rows); and with only B's bucket bound, A's PUT takes the empty
/// plan and launches nothing (B's binding never applies to A).
#[test]
fn s27_3e_a_tenants_binding_never_resolves_another_tenants_release() {
    let root = scratch("e2e-tenancy");
    let ra = Plugin::new(b"\x7fELF tenant A worker").install(&root);
    let rb = Plugin::new(b"\x7fELF tenant B worker").install(&root);
    let (a, b) = (ctx_of(0x01, 0x02, 0x14), ctx_of(0x03, 0x04, 0x24));
    // only B is bound
    let (r, launches) = resolver(&root, 2, Answer::Policy);
    let mem = Mem::default();
    seed(&mem, &b, 0x24, &[binding(0xB, 0x24, rb, &[PUT], true)]);
    assert_eq!(
        put(&r, &mem, &a, &target(false)).map(|p| p.is_none()),
        Ok(true)
    );
    assert!(launches.lock().unwrap().is_empty(), "B's binding ran for A");
    assert_eq!(
        put(&r, &mem, &b, &target(false)).map(|p| p.is_none()),
        Err((RpcStatus::Failed, nv_stx_errors::ext::EXT_HOOK_DENIED))
    );
    assert_eq!(launched(&launches), vec![([0xB; 16], rb)]);
    // both bound: each PUT runs its own binding's release
    seed(&mem, &a, 0x14, &[binding(0xA, 0x14, ra, &[PUT], true)]);
    assert_eq!(
        put(&r, &mem, &a, &target(true)).map(|p| p.is_none()),
        Ok(true)
    );
    assert_eq!(launched(&launches), vec![([0xB; 16], rb), ([0xA; 16], ra)]);
    let _ = std::fs::remove_dir_all(&root);
}

/// The coordinator's fail-closed rule for every resolved gate (slice-4 review (1)): a bound `get.admit`, even one the
/// binding marks optional (CP-007's deny-read bundle), refuses the GET when its worker times out or crashes; never a
/// read bypass. ALLOW twin: the same binding's worker answering `Continue` serves the GET.
#[test]
fn s27_3e_a_bound_optional_get_admit_whose_worker_times_out_or_crashes_refuses_the_get() {
    let root = scratch("e2e-get");
    let release = Plugin::new(WORKER).install(&root);
    let ctx = put_ctx();
    let mem = Mem::default();
    seed(
        &mem,
        &ctx,
        BUCKET,
        &[binding(1, BUCKET, release, &[GET], false)],
    );
    let ds: [(&[u8], &[u8]); 1] = [(b"dataset-id", b"ds-1")];
    let view = || MetadataView {
        content_type: b"text/csv",
        user_metadata: &ds,
    };
    for (e, code) in [
        (ExtError::HookTimeout, nv_stx_errors::ext::EXT_HOOK_TIMEOUT),
        (
            ExtError::WorkerCrashed,
            nv_stx_errors::ext::EXT_WORKER_CRASHED,
        ),
    ] {
        let (r, _) = resolver(&root, 1, Answer::Fail(e));
        assert_eq!(
            get_admit_resolved(&r, &mem, |f| block_on(f), &ctx, 1, view()),
            Err((RpcStatus::Failed, code)),
            "{e:?}"
        );
    }
    let (r, launches) = resolver(&root, 1, Answer::Policy);
    assert_eq!(
        get_admit_resolved(&r, &mem, |f| block_on(f), &ctx, 1, view()),
        Ok(())
    );
    assert_eq!(launched(&launches), vec![([1; 16], release)]);
    let _ = std::fs::remove_dir_all(&root);
}

/// A CompleteMultipartUpload into a bucket bound to object.pre-publish gets the binding's worker as its gate; an
/// unbound bucket's gets none; a binding whose release is missing refuses the Complete.
#[test]
fn s27_3e_a_bound_complete_gets_its_bindings_pre_publish_gate() {
    let root = scratch("e2e-complete");
    let release = Plugin::new(WORKER).install(&root);
    let (r, _) = resolver(&root, 1, Answer::Policy);
    let ctx = put_ctx();
    let mem = Mem::default();
    assert!(
        complete_pre_publish_resolved(&r, &mem, |f| block_on(f), &ctx, 1)
            .unwrap()
            .0
            .is_none()
    );
    seed(
        &mem,
        &ctx,
        BUCKET,
        &[binding(1, BUCKET, release, &[PRE], true)],
    );
    let g = complete_pre_publish_resolved(&r, &mem, |f| block_on(f), &ctx, 1)
        .unwrap()
        .0
        .expect("a bound Complete is gated");
    assert_eq!(g.package, release);
    let mem = Mem::default();
    seed(
        &mem,
        &ctx,
        BUCKET,
        &[binding(2, BUCKET, [0x42; 32], &[PRE], true)],
    );
    assert_eq!(
        complete_pre_publish_resolved(&r, &mem, |f| block_on(f), &ctx, 1).map(|(g, _)| g.is_some()),
        Err((RpcStatus::Failed, nv_stx_errors::ext::EXT_PROVIDER_MISSING))
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// S3.7: a refused hook is audited on the resolver path as on the gate path. DENY: the bound worker's put.admit veto
/// hands one `ext.hook.denied` to the sink (put.admit, the code the caller saw), and so does a Complete whose
/// pre-publish binding names a missing release (object.pre-publish); the refusals returned are unchanged. ALLOW: an
/// admitted PUT and a gated Complete hand nothing over.
#[test]
fn s37_a_resolver_refusal_is_audited_and_an_admitted_request_is_not() {
    use crate::exec::hook_denied::{DenialSink, Recorded};
    let root = scratch("e2e-audit");
    let release = Plugin::new(WORKER).install(&root);
    let (r, _) = resolver(&root, 2, Answer::Policy);
    let ctx = put_ctx();
    let mem = Mem::default();
    seed(
        &mem,
        &ctx,
        BUCKET,
        &[binding(1, BUCKET, release, &[PUT, PRE], true)],
    );
    let rec = Recorded::default();
    let sink: Option<&dyn DenialSink> = Some(&rec);
    let seen = |rec: &Recorded| -> Vec<(&'static str, &'static str)> {
        rec.0
            .lock()
            .unwrap()
            .iter()
            .map(|d| (d.hook, d.code))
            .collect()
    };
    // ALLOW: a PUT the worker admits (dataset-id) and a gated Complete record nothing
    let admitted = then_put_resolved_audited(
        sink,
        &r,
        &mem,
        |f| block_on(f),
        &ctx,
        1,
        &target(true),
        |g| g.pre_publish.is_some(),
    );
    assert_eq!(admitted, Ok(true));
    // (S3.3 M1: a Complete is refused while a put.admit plan runs, so the gated Complete's bucket binds pre-publish only)
    let pre_only = Mem::default();
    seed(
        &pre_only,
        &ctx,
        BUCKET,
        &[binding(1, BUCKET, release, &[PRE], true)],
    );
    assert!(
        complete_pre_publish_resolved_audited(sink, &r, &pre_only, |f| block_on(f), &ctx, 1)
            .unwrap()
            .0
            .is_some()
    );
    assert_eq!(seen(&rec), vec![]);
    // DENY: the worker's veto, once, as put.admit with the code returned
    let denied = then_put_resolved_audited(
        sink,
        &r,
        &mem,
        |f| block_on(f),
        &ctx,
        1,
        &target(false),
        |_| (),
    );
    assert_eq!(
        denied,
        Err((RpcStatus::Failed, nv_stx_errors::ext::EXT_HOOK_DENIED))
    );
    assert_eq!(seen(&rec), vec![("put.admit", "EXT_HOOK_DENIED")]);
    // DENY: a Complete whose binding's release is missing, as object.pre-publish
    let missing = Mem::default();
    seed(
        &missing,
        &ctx,
        BUCKET,
        &[binding(2, BUCKET, [0x42; 32], &[PRE], true)],
    );
    assert_eq!(
        complete_pre_publish_resolved_audited(sink, &r, &missing, |f| block_on(f), &ctx, 1)
            .map(|(g, _)| g.is_some()),
        Err((RpcStatus::Failed, nv_stx_errors::ext::EXT_PROVIDER_MISSING))
    );
    assert_eq!(
        seen(&rec),
        vec![
            ("put.admit", "EXT_HOOK_DENIED"),
            ("object.pre-publish", "EXT_PROVIDER_MISSING")
        ]
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// `create_upload_resolved` for `ctx` over `mem`: `Ok(true)` when the create ran, the refusal otherwise.
fn create(mem: &Mem, ctx: &RequestContext) -> Result<bool, (RpcStatus, nv_stx_errors::ErrorCode)> {
    let mut ran = false;
    let out = create_upload_resolved(
        mem,
        |f| block_on(f),
        ctx,
        || {
            ran = true;
        },
    );
    out.map(|()| ran)
}

/// DENY (review M1, the XO's fail-closed ruling): a CreateMultipartUpload on a bucket with an Active binding subscribed
/// to put.admit (alone, or with object.pre-publish) is refused `EXT_UNSUPPORTED` before the create runs, so no upload
/// is stored and no worker is launched; the code renders as S3 `NotImplemented` 501. A plan that refuses (two active
/// put.admit bindings) or a records read that fails (an unreadable head row) refuses the create too.
#[test]
fn s27_3e_a_create_multipart_upload_on_a_put_admit_bound_bucket_is_refused_and_stores_nothing() {
    let root = scratch("e2e-mpu-deny");
    let release = Plugin::new(WORKER).install(&root);
    let (_r, launches) = resolver(&root, 2, Answer::Policy);
    let ctx = put_ctx();
    // S3.8: a put.inspect binding too (the parts would carry bytes it never inspects); S3.3: and a bound
    // multipart.part-ready (4) gate, which does not run on parts here either
    for hooks in [&[PUT][..], &[PUT, PRE][..], &[INSPECT][..], &[4][..]] {
        let mem = Mem::default();
        let mut b = binding(1, BUCKET, release, hooks, true);
        // put.inspect offers the streaming mode only (SEAM-16 hook catalogue)
        for s in &mut b.subscriptions {
            if s.hook == 2 {
                s.mode = HookMode::Streaming as i32;
            }
        }
        seed(&mem, &ctx, BUCKET, &[b]);
        assert_eq!(
            create(&mem, &ctx),
            Err((RpcStatus::Failed, nv_stx_errors::ext::EXT_UNSUPPORTED)),
            "{hooks:?}"
        );
    }
    let s3 = nv_stx_errors::map::s3::to_s3(
        &nv_stx_errors::NvStxError::builder(nv_stx_errors::ext::EXT_UNSUPPORTED).build(),
        nv_stx_errors::map::s3::S3Resource::Upload,
    );
    assert_eq!((s3.code, s3.http), ("NotImplemented", 501));
    // two active put.admit bindings: the plan refuses, so does the create
    let mem = Mem::default();
    seed(
        &mem,
        &ctx,
        BUCKET,
        &[
            binding(1, BUCKET, release, &[PUT], true),
            binding(2, BUCKET, release, &[PUT], true),
        ],
    );
    assert!(create(&mem, &ctx).is_err());
    // an unreadable head row: the read fails, so does the create
    let mem = Mem::default();
    let scope = MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo).unwrap();
    mem.rows.lock().unwrap().insert(
        PluginBindingKey::head(tid(BUCKET)).encode(&scope).unwrap(),
        (1, b"\xff\xff not a head".to_vec()),
    );
    assert!(create(&mem, &ctx).is_err());
    assert!(
        launches.lock().unwrap().is_empty(),
        "a refused create launched a worker"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// ALLOW twin: with no put.admit binding (no records, a head row naming no binding, or a binding subscribed to
/// object.pre-publish or get.admit only) the create runs, no worker is launched for it, and the Complete gets only the
/// pre-publish gate its records name (the binding's, on a pre-publish-only bucket). UploadPart's arm takes no gate.
#[test]
fn s27_3e_a_create_multipart_upload_without_a_put_admit_binding_still_works() {
    let root = scratch("e2e-mpu-allow");
    let release = Plugin::new(WORKER).install(&root);
    let (r, launches) = resolver(&root, 2, Answer::Policy);
    let ctx = put_ctx();
    let mem = Mem::default();
    assert_eq!(create(&mem, &ctx), Ok(true), "no records");
    assert!(
        complete_pre_publish_resolved(&r, &mem, |f| block_on(f), &ctx, 1)
            .unwrap()
            .0
            .is_none()
    );
    seed(&mem, &ctx, BUCKET, &[]);
    assert_eq!(create(&mem, &ctx), Ok(true), "a head with no binding");
    for (hooks, gated) in [(&[GET][..], false), (&[PRE][..], true)] {
        let mem = Mem::default();
        seed(
            &mem,
            &ctx,
            BUCKET,
            &[binding(1, BUCKET, release, hooks, true)],
        );
        assert_eq!(create(&mem, &ctx), Ok(true), "{hooks:?}");
        assert!(
            launches.lock().unwrap().is_empty(),
            "the create launched a worker"
        );
        let (g, _) = complete_pre_publish_resolved(&r, &mem, |f| block_on(f), &ctx, 1).unwrap();
        assert_eq!(g.map(|g| g.package), gated.then_some(release), "{hooks:?}");
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// Seeds `ctx`'s bucket `bucket` with a limits document whose `plugin_jobs` (`0x0020`) ceiling is `ceiling` (bytes).
fn seed_jobs_limit(mem: &Mem, ctx: &RequestContext, bucket: u8, ceiling: Vec<u8>) {
    use nv_stx_metadata::authority::BucketLimitsKey;
    use nv_stx_metadata::records::bucket_limits::{BucketLimitEntry, BucketLimitsDocument};
    let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap();
    let doc = BucketLimitsDocument {
        bucket: raw(bucket).to_vec(),
        limits_generation: 1,
        entries: vec![BucketLimitEntry {
            dimension: 0x0020,
            ceiling,
            guaranteed: 0,
            burst: vec![1],
        }],
    };
    let mut body = Vec::new();
    doc.encode_body(&mut body).unwrap();
    let k = BucketLimitsKey {
        bucket: tid(bucket),
    }
    .encode(&scope)
    .unwrap();
    mem.rows.lock().unwrap().insert(k, (1, body));
}

/// S3.4 T5 (SEAM-21 INV-ADM-48, CT-ADM-36 unit part). A bound bucket with `plugin_jobs` = 1:
/// - ALLOW: one PUT passes and holds one slot through its PUT arm;
/// - DENY: a second PUT while the first is in flight is refused `ADM_RATE_LIMITED` (503 SlowDown) before any worker
///   call or PUT arm;
/// - the slot returns on every exit: a pass, a put.admit veto and a PUT arm that panics (a client gone) each leave the
///   bucket holding 0, and the next PUT passes again.
#[test]
fn s34_t5_a_bound_put_takes_a_plugin_jobs_slot_and_is_refused_at_the_ceiling() {
    use nv_stx_admission::LimitValue;
    let root = scratch("t5-jobs");
    let release = Plugin::new(WORKER).install(&root);
    let (r, launches) = resolver(&root, 2, Answer::Policy);
    let ctx = put_ctx();
    let mem = Mem::default();
    seed(
        &mem,
        &ctx,
        BUCKET,
        &[binding(1, BUCKET, release, &[PUT, PRE], true)],
    );
    seed_jobs_limit(&mem, &ctx, BUCKET, LimitValue::Max(1).to_bytes());
    let b = tid(BUCKET);
    let mut inner = None;
    let first = then_put_resolved(
        &r,
        &mem,
        |f| block_on(f),
        &ctx,
        1,
        &target(true),
        |pre| {
            let mut ran = false;
            let second = then_put_resolved(
                &r,
                &mem,
                |f| block_on(f),
                &ctx,
                1,
                &target(true),
                |_| {
                    ran = true;
                },
            );
            inner = Some((r.jobs().held(b), second, ran));
            pre.pre_publish.is_some()
        },
    );
    assert_eq!(first, Ok(true), "under the ceiling the PUT passes");
    let (held, second, ran) = inner.unwrap();
    assert_eq!(held, 1, "the PUT holds its slot through the PUT arm");
    assert_eq!(
        second,
        Err((RpcStatus::Failed, nv_stx_errors::adm::ADM_RATE_LIMITED))
    );
    assert!(!ran, "a refused PUT never reaches the PUT arm");
    assert_eq!(
        launches.lock().unwrap().len(),
        1,
        "the refused PUT launched nothing"
    );
    assert_eq!(r.jobs().held(b), 0, "the slot returns when the PUT ends");

    let vetoed = then_put_resolved(&r, &mem, |f| block_on(f), &ctx, 1, &target(false), |_| ());
    assert_eq!(
        vetoed,
        Err((RpcStatus::Failed, nv_stx_errors::ext::EXT_HOOK_DENIED))
    );
    assert_eq!(r.jobs().held(b), 0, "a refused PUT returns its slot");

    let gone = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        then_put_resolved(
            &r,
            &mem,
            |f| block_on(f),
            &ctx,
            1,
            &target(true),
            |_| std::panic::resume_unwind(Box::new("the client went away")),
        )
    }));
    assert!(gone.is_err());
    assert_eq!(r.jobs().held(b), 0, "an aborted PUT returns its slot");
    assert_eq!(
        put(&r, &mem, &ctx, &target(true)).map(|p| p.is_some()),
        Ok(true),
        "after every exit the next PUT passes"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// S3.4 T5: an unbound bucket is never limited: no plan runs, so no slot is taken and no limits read, even at a
/// `plugin_jobs` ceiling of 0.
#[test]
fn s34_t5_an_unbound_bucket_is_never_limited() {
    use nv_stx_admission::LimitValue;
    let root = scratch("t5-unbound");
    let (r, launches) = resolver(&root, 1, Answer::Policy);
    let ctx = put_ctx();
    let mem = Mem::default();
    seed_jobs_limit(&mem, &ctx, BUCKET, LimitValue::Max(0).to_bytes());
    assert_eq!(
        put(&r, &mem, &ctx, &target(false)).map(|p| p.is_none()),
        Ok(true)
    );
    assert_eq!(r.jobs().held(tid(BUCKET)), 0);
    assert!(
        matches!(
            complete_pre_publish_resolved(&r, &mem, |f| block_on(f), &ctx, 1),
            Ok((None, None))
        ),
        "an unbound Complete takes no slot"
    );
    assert!(launches.lock().unwrap().is_empty(), "nothing launched");
    let _ = std::fs::remove_dir_all(&root);
}

/// S3.4 T5, review M1 (XO: MAJOR). A bound CompleteMultipartUpload takes a `plugin_jobs` slot at admission exactly
/// as a PUT does (SEAM-21 INV-ADM-48), with `plugin_jobs` = 1:
/// - ALLOW: a Complete under the ceiling passes with its pre-publish gate and holds one slot until its caller drops
///   it; the slot then returns and the next Complete passes again;
/// - DENY: a Complete while the bucket is at its ceiling is refused `ADM_RATE_LIMITED` (503 SlowDown) and takes no
///   slot.
#[test]
fn s34_t5_a_bound_complete_takes_a_plugin_jobs_slot_and_is_refused_at_the_ceiling() {
    use nv_stx_admission::LimitValue;
    let root = scratch("t5-complete");
    let release = Plugin::new(WORKER).install(&root);
    let (r, _) = resolver(&root, 1, Answer::Policy);
    let ctx = put_ctx();
    let mem = Mem::default();
    seed(
        &mem,
        &ctx,
        BUCKET,
        &[binding(1, BUCKET, release, &[PRE], true)],
    );
    seed_jobs_limit(&mem, &ctx, BUCKET, LimitValue::Max(1).to_bytes());
    let b = tid(BUCKET);
    let complete = || complete_pre_publish_resolved(&r, &mem, |f| block_on(f), &ctx, 1);

    let (gate, slot) = complete().expect("under the ceiling the Complete passes");
    assert_eq!(gate.map(|g| g.package), Some(release));
    assert!(slot.is_some());
    assert_eq!(r.jobs().held(b), 1, "the Complete holds its slot");

    assert_eq!(
        complete().map(|(g, s)| (g.is_some(), s.is_some())),
        Err((RpcStatus::Failed, nv_stx_errors::adm::ADM_RATE_LIMITED)),
        "a Complete at the ceiling is refused SlowDown"
    );
    assert_eq!(r.jobs().held(b), 1, "the refused Complete took no slot");

    drop(slot);
    assert_eq!(
        r.jobs().held(b),
        0,
        "the slot returns when the Complete ends"
    );
    let (gate, slot) = complete().expect("after the release the next Complete passes");
    assert!(gate.is_some() && slot.is_some());
    assert_eq!(r.jobs().held(b), 1);
    drop(slot);
    assert_eq!(r.jobs().held(b), 0);
    let _ = std::fs::remove_dir_all(&root);
}

/// S3.3 (WP-D2-03 tasks 1-2, SEAM-16 INV-EXT-18/-20). On a resolver with a node, a bound bucket's `object.pre-publish`
/// gate mints its receipt as the stored binding, at the binding-set generation of the bucket's head row (4 here, so
/// never a constant), and the kernel releases the candidate on it: the release row records `Released`, one clean ref
/// naming the binding, and generation 4. The same gate denying records nothing and refuses. A resolver with no node
/// mints none.
#[test]
fn s33_a_bound_pre_publish_gate_mints_receipts_as_its_stored_binding() {
    use crate::exec::pre_publish::{Candidate, run_released};
    use nv_stx_object_io::pipeline::engine::PutMetadata;
    use nv_stx_types::processing::{EvidenceState, ReleaseState};
    let root = scratch("s33-receipts");
    let release = Plugin::new(WORKER).install(&root);
    let (r, _) = resolver(&root, 1, Answer::Policy);
    let ctx = put_ctx();
    let mem = Mem::default();
    seed(
        &mem,
        &ctx,
        BUCKET,
        &[binding(1, BUCKET, release, &[PRE], true)],
    );
    let scope = MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo).unwrap();
    let mut head = Vec::new();
    BindingSetHead {
        binding_set_generation: 4,
    }
    .encode_body(&mut head)
    .unwrap();
    mem.rows.lock().unwrap().insert(
        PluginBindingKey::head(tid(BUCKET)).encode(&scope).unwrap(),
        (1, head),
    );
    let gate = |r: &Resolver| {
        complete_pre_publish_resolved(r, &mem, |f| block_on(f), &ctx, 4)
            .unwrap()
            .0
            .expect("a bound Complete is gated")
    };
    assert!(gate(&r).receipts.is_none(), "no node: no receipts");
    // S3.3 task 6 (SEAM-16 INV-EXT-22): the gate runs only at the head row's generation; a stale pin refuses first
    for stale in [1, 3, 5] {
        assert_eq!(
            complete_pre_publish_resolved(&r, &mem, |f| block_on(f), &ctx, stale)
                .map(|(g, _)| g.is_some()),
            Err((
                RpcStatus::StaleGeneration,
                nv_stx_errors::dm::DM_STALE_GENERATION
            )),
            "pin {stale} against head generation 4"
        );
    }

    let r = r.with_node(nv_stx_types::id::NodeId::from_bytes([0x11; 16]).unwrap());
    let g = gate(&r);
    assert!(g.receipts.is_some());
    let key = ObjectKey::from_wire_bytes(KEY).unwrap();
    let allowed = PutMetadata {
        user_metadata: vec![(b"dataset-id".to_vec(), b"d1".to_vec())],
        ..PutMetadata::default()
    };
    let c = Candidate {
        bucket: tid(BUCKET),
        key: &key,
        len: 3,
        metadata: &allowed,
    };
    let candidate: InternalGenerationId = tid(BUCKET);
    let (_, decided) = run_released(&g, &ctx, &c, Some((candidate, [0x9A; 32])), &[]).unwrap();
    let d = decided.expect("a released bound answer carries its decision");
    assert_eq!(d.state, ReleaseState::Released);
    assert_eq!(
        d.binding_set_generation.get(),
        4,
        "the head row's generation"
    );
    assert_eq!(d.receipts.len(), 1);
    assert_eq!(
        d.receipts[0].binding,
        BindingId::from_bytes([1; 16]).unwrap()
    );
    assert_eq!(d.receipts[0].evidence, EvidenceState::Clean);

    let denied = PutMetadata::default();
    let c = Candidate {
        metadata: &denied,
        ..c
    };
    assert_eq!(
        run_released(&g, &ctx, &c, Some((candidate, [0x9A; 32])), &[]).map(|(_, d)| d.is_some()),
        Err((RpcStatus::Failed, nv_stx_errors::ext::EXT_HOOK_DENIED))
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// S3.3 G6 (SEAM-05 §3.13, SEAM-16 INV-EXT-18), a required non-pre-publish gate. On a resolver with a node, a bucket
/// bound to `put.admit` and `object.pre-publish` (head row generation 4):
/// - ALLOW: the PUT's `put.admit` answer is a required gate of its release, and its receipt for the candidate, minted as
///   the stored binding at generation 4, releases it together with pre-publish's: two clean refs, put.admit first. A
///   bucket whose only earlier gate answered releases on that receipt alone (`release_prior`).
/// - DENY: a `put.admit` that never continued (no receipt) refuses the release, though pre-publish allows; so does a
///   stale `put.admit` receipt, minted at the binding-set generation the bucket had moved to (5) after the pre-publish
///   gate was read at 4.
#[test]
fn s33_g6_a_required_put_admit_gate_needs_its_receipt_for_the_candidate() {
    use crate::exec::pre_publish::{Candidate, release_prior, run_released};
    use nv_stx_object_io::pipeline::engine::PutMetadata;
    use nv_stx_types::processing::{EvidenceState, ReleaseState};
    let root = scratch("s33-g6");
    let release = Plugin::new(WORKER).install(&root);
    let (r, _) = resolver(&root, 1, Answer::Policy);
    let r = r.with_node(nv_stx_types::id::NodeId::from_bytes([0x11; 16]).unwrap());
    let ctx = put_ctx();
    let mem = Mem::default();
    seed(
        &mem,
        &ctx,
        BUCKET,
        &[binding(1, BUCKET, release, &[PUT, PRE], true)],
    );
    let scope = MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo).unwrap();
    let head_at = |generation| {
        let mut head = Vec::new();
        BindingSetHead {
            binding_set_generation: generation,
        }
        .encode_body(&mut head)
        .unwrap();
        mem.rows.lock().unwrap().insert(
            PluginBindingKey::head(tid(BUCKET)).encode(&scope).unwrap(),
            (1, head),
        );
    };
    let gates = |pin| {
        then_put_resolved(&r, &mem, |f| block_on(f), &ctx, pin, &target(true), |g| g).unwrap()
    };
    head_at(4);
    // the dispatch pins the head row's generation (S3.3 task 6, #2912)
    let g = gates(4);
    assert_eq!(g.prior.len(), 1, "put.admit is a required earlier gate");
    assert_eq!(
        g.prior[0].answered,
        Some(0),
        "it continued, inspecting no byte"
    );
    assert!(g.put_inspect.is_none());
    let pre = g.pre_publish.clone().expect("pre-publish is bound");
    let key = ObjectKey::from_wire_bytes(KEY).unwrap();
    let allowed = PutMetadata {
        user_metadata: vec![(b"dataset-id".to_vec(), b"d1".to_vec())],
        ..PutMetadata::default()
    };
    let c = Candidate {
        bucket: tid(BUCKET),
        key: &key,
        len: 3,
        metadata: &allowed,
    };
    let candidate: InternalGenerationId = tid(BUCKET);
    let content = Some((candidate, [0x9A; 32]));

    // ALLOW: both required gates' receipts for this candidate
    let (_, d) = run_released(&pre, &ctx, &c, content, &g.prior).unwrap();
    let d = d.expect("released");
    assert_eq!(
        (d.state, d.binding_set_generation.get()),
        (ReleaseState::Released, 4)
    );
    assert_eq!(
        d.receipts
            .iter()
            .map(|x| (x.hook, x.evidence))
            .collect::<Vec<_>>(),
        vec![(1, EvidenceState::Clean), (6, EvidenceState::Clean)]
    );
    // ALLOW: put.admit alone (no pre-publish gate) releases on its own receipt
    let d = release_prior(&ctx, &c, content, &g.prior)
        .unwrap()
        .expect("released");
    assert_eq!(
        (d.state, d.receipts.len(), d.receipts[0].hook),
        (ReleaseState::Released, 1, 1)
    );

    // DENY: a put.admit with no receipt (it never continued) refuses, pre-publish's allow notwithstanding
    let mut missing = g.prior.clone();
    missing[0].answered = None;
    let refused = Err((RpcStatus::Internal, nv_stx_errors::err::ERR_INTERNAL));
    assert_eq!(
        run_released(&pre, &ctx, &c, content, &missing).map(|(_, d)| d.is_some()),
        refused
    );
    assert_eq!(
        release_prior(&ctx, &c, content, &missing).map(|d| d.is_some()),
        refused
    );
    // DENY: a stale put.admit receipt (the bucket's bindings moved to generation 5 after pre-publish was read at 4)
    head_at(5);
    let moved = gates(5);
    assert_eq!(
        run_released(&pre, &ctx, &c, content, &moved.prior).map(|(_, d)| d.is_some()),
        refused
    );
    // DENY: no content to bind the receipts to refuses, never publishes past the required gate
    assert_eq!(
        release_prior(&ctx, &c, None, &g.prior).map(|d| d.is_some()),
        refused
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// S3.3 (review M1 of #3262, the XO's MAJOR): an upload created on an unbound bucket, which then gains a required
/// `put.admit` binding, is never completed past that gate.
/// - DENY: create (allowed, nothing bound), bind put.admit, then the Complete is refused `EXT_UNSUPPORTED` before any
///   gate, slot or publication; the same for a put.inspect or part-ready binding added after the create.
/// - ALLOW: create and Complete with no binding change completes (no gate, no slot); a binding to object.pre-publish
///   alone still completes through its gate.
#[test]
fn s33_m1_a_complete_after_a_binding_was_added_to_its_upload_s_bucket_is_refused() {
    let root = scratch("s33-m1");
    let release = Plugin::new(WORKER).install(&root);
    let (r, launches) = resolver(&root, 1, Answer::Policy);
    let ctx = put_ctx();
    let complete = |mem: &Mem| {
        complete_pre_publish_resolved(&r, mem, |f| block_on(f), &ctx, 1)
            .map(|(g, s)| (g.is_some(), s.is_some()))
    };

    // ALLOW: no binding change between the create and the Complete
    let mem = Mem::default();
    seed(&mem, &ctx, BUCKET, &[]);
    assert_eq!(create(&mem, &ctx), Ok(true));
    assert_eq!(complete(&mem), Ok((false, false)));

    // DENY: a required gate bound after the create refuses the Complete
    for hook in [PUT, 2, 4] {
        let mem = Mem::default();
        seed(&mem, &ctx, BUCKET, &[]);
        assert_eq!(create(&mem, &ctx), Ok(true), "created unbound");
        let mut b = binding(1, BUCKET, release, &[hook], true);
        if hook == 2 {
            // put.inspect offers the streaming mode only
            b.subscriptions[0].mode = HookMode::Streaming as i32;
        }
        seed(&mem, &ctx, BUCKET, &[b]);
        assert_eq!(
            complete(&mem),
            Err((RpcStatus::Failed, nv_stx_errors::ext::EXT_UNSUPPORTED)),
            "hook {hook}"
        );
    }
    assert!(
        launches.lock().unwrap().is_empty(),
        "no refused Complete launched a worker"
    );

    // ALLOW: a binding to object.pre-publish alone, added after the create, still completes through its gate
    let mem = Mem::default();
    seed(&mem, &ctx, BUCKET, &[]);
    assert_eq!(create(&mem, &ctx), Ok(true));
    seed(
        &mem,
        &ctx,
        BUCKET,
        &[binding(1, BUCKET, release, &[PRE], true)],
    );
    assert_eq!(complete(&mem), Ok((true, true)));
    let _ = std::fs::remove_dir_all(&root);
}
