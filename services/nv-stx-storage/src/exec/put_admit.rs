//! `put.admit` on a PutObject, after admission and before `Accepted` (WP-D1-07 slice 2; SEAM-16 §3.9, §3.20.2).
//!
//! On a product start the gates are the binding resolver's ([`then_put_resolved`]; S2.7 3e): the bucket's records
//! decide, and a bound binding's own worker answers. No build that can create a binding runs the zero-plugin host
//! (INV-EXT-79). On a bed with no gate configured nothing runs (no binding is creatable there without one). On a bed
//! built with the `dev-gate` feature and a `[dev_gate]` table, the gate is the development gate
//! provider, which asks `nv-stx-plugin dev --serve` over `nvpv/1`. It sees the PUT's `Content-Type` and
//! `x-amz-meta-*` (SEAM-08 PutTarget fields 5 and 6) and nothing else: no body (INV-EXT-32). Storage enforces it
//! (INV-EXT-22): a veto, a missing or failed provider, or an outcome this PUT cannot apply refuses the PUT before any
//! byte is staged, and none of them is ever a pass (INV-EXT-18).
//!
//! On a bed built with `dev-worker` and a `[dev_worker]` table (WP-D1-07 task 2 t2b), the gate is instead the worker
//! supervisor's (`nv_stx_extension::supervisor`): storage starts the plugin worker itself on first use, pinned to the
//! release digest, and replaces it when it crashes, misses its deadline or breaks its session (SEAM-16 §3.21, §6.2).

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use nv_stx_errors::{ErrorCode, NvStxError, adm, ext};
use nv_stx_extension_api::dispatch::{BindingRef, HookDispatcher, MetadataView};
use nv_stx_extension_api::errors::ExtError;
use nv_stx_extension_api::hooks::{GateOutcome, HookId};
use nv_stx_metadata::authority::{MetadataAuthority, MetadataScope, ScopePurpose};
use nv_stx_rpc::proto::exec as px;
use nv_stx_rpc::status::RpcStatus;
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::BucketId;

use super::binding_gate::{self, Bound, Plan};
use super::gate_buckets::GateBuckets;
use super::pre_publish::PrePublishGate;
use super::resolver::{BoundWorker, Resolver};
use nv_stx_metadata::authority::MdError;

/// How long one `put.admit` may take before the gate fails (closed).
pub(crate) const PUT_ADMIT_DEADLINE: Duration = Duration::from_secs(2);

/// (S2.7 3e) A bucket's binding plans for `N` hooks, each with the binding it runs under.
pub(crate) type PlanSet<const N: usize> = [(Plan, Option<Bound>); N];

/// (S2.7 3e) One read of a bucket's binding plans for `N` hooks ([`binding_gate::resolved_plans`]).
pub(crate) type Plans<const N: usize> = Result<PlanSet<N>, MdError>;

/// (S2.7 3e) The plans of `hooks` for the request `ctx` on a resolving host, read from `md` and driven by `block_on`.
/// With no bucket or no scope the plan cannot be read, so the request is refused, never passed (SEAM-16 INV-EXT-18).
fn resolved<M: MetadataAuthority, const N: usize>(
    md: &M,
    ctx: &RequestContext,
    hooks: [u32; N],
    block_on: impl FnOnce(Pin<&mut dyn Future<Output = Plans<N>>>) -> Plans<N>,
) -> Result<PlanSet<N>, (RpcStatus, ErrorCode)> {
    let (Some(b), Ok(scope)) = (
        ctx.bucket(),
        MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo),
    ) else {
        return Err((RpcStatus::Internal, nv_stx_errors::err::ERR_INTERNAL));
    };
    block_on(std::pin::pin!(binding_gate::resolved_plans(
        md, &scope, b.bucket, hooks
    )))
    .map_err(|e| (RpcStatus::Failed, e.code()))
}

/// (S2.7 3e) The worker one plan runs on: `None` for the empty plan or a bucket with no records (INV-EXT-38: no
/// lookup, launch or worker RPC), the plan's refusal, or the binding's worker from `resolver`, whose failure refuses
/// with its code (INV-EXT-18, INV-EXT-39). S3.3 task 6: a bound worker runs only when the dispatch's pinned binding
/// generation (`pinned`, the lb's read of the same head row) equals the bucket's binding-set generation in storage's
/// own read; a stale pin is refused `StaleGeneration` before any lookup, launch or worker RPC.
fn worker_of(
    resolver: &Resolver,
    plan: (Plan, Option<Bound>),
    pinned: u64,
) -> Result<Option<(BoundWorker, Bound)>, (RpcStatus, ErrorCode)> {
    match plan {
        (Plan::NoRecords | Plan::Empty, _) => Ok(None),
        (Plan::Refuse(c), _) => Err((RpcStatus::Failed, c)),
        // SEAM-16 INV-EXT-22: storage re-verifies the binding generation itself; the lb's pin alone never authorizes
        // (SEAM-08's INV-RPC-03), and a pin that is not storage's current read refuses
        (Plan::Run, Some(b)) if b.set_generation != pinned => {
            tracing::info!(
                pinned,
                current = b.set_generation,
                "exec: stale binding-set pin refused before a bound gate"
            );
            Err((
                RpcStatus::StaleGeneration,
                nv_stx_errors::dm::DM_STALE_GENERATION,
            ))
        }
        (Plan::Run, Some(b)) => resolver
            .bound(&b)
            .map(|w| Some((w, b)))
            .map_err(|e| (RpcStatus::Failed, gate_failure(e))),
        // a Run always names its binding (`binding_gate::bound_from`); without one nothing is guessed
        (Plan::Run, None) => Err((RpcStatus::Internal, nv_stx_errors::err::ERR_INTERNAL)),
    }
}

/// (S2.7 3e) The `object.pre-publish` gate one plan installs on a PUT or a Complete: the binding's worker, a required
/// gate (`deny`), named by its release on each `ext.hook` span. S3.3 (WP-D2-03 tasks 1-2): on a resolver with a node,
/// each answer mints a receipt authored by the stored binding at the bucket's binding-set generation, the kernel's
/// release decision needs it clean for this exact candidate, and the version release row records it
/// ([`ReceiptBook::for_binding`](super::receipts::ReceiptBook::for_binding)). A resolver with no node mints none: the
/// worker's answer decides alone, rechecked by the kernel in the publication (SEAM-16 INV-EXT-26).
fn pre_publish_of(
    resolver: &Resolver,
    plan: (Plan, Option<Bound>),
    pinned: u64,
) -> Result<Option<PrePublishGate>, (RpcStatus, ErrorCode)> {
    worker_of(resolver, plan, pinned)?
        .map(|(w, b)| {
            let receipts = match resolver.node() {
                None => None,
                // SEAM-16 INV-EXT-18: a bound gate whose receipts cannot be authored is refused, never run receiptless
                Some(node) => Some(Arc::new(
                    super::receipts::ReceiptBook::for_binding(node, &b)
                        .ok_or((RpcStatus::Internal, nv_stx_errors::err::ERR_INTERNAL))?,
                )),
            };
            Ok(PrePublishGate {
                gate: Arc::new(w),
                package: b.release,
                optional: false,
                receipts,
            })
        })
        .transpose()
}

/// (S2.7 3e, S3.8) The gates a bucket's binding installs on one PutObject on a resolving host: its W5 pre-publish gate
/// and its W2 put.inspect gate, each the binding's own worker (`None`: that hook's plan is empty). (S3.3, WP-D2-03;
/// SEAM-05 §3.13 G6) Also its required gates that answer before the release decision (`put.admit`, which has answered
/// Continue, and `put.inspect`), each with the receipt book of its stored binding: the release at W5 needs a receipt
/// for this candidate from every one of them. With no node no receipt is minted, and the list is empty.
#[derive(Debug, Default)]
pub(crate) struct Gates {
    pub(crate) pre_publish: Option<PrePublishGate>,
    pub(crate) put_inspect: Option<PrePublishGate>,
    pub(crate) prior: Vec<super::receipts::PriorGate>,
}

/// The required earlier gate `hook` a bound binding `b` answers on a resolver with a node (S3.3 G6); `None` with no node.
/// A binding whose receipts cannot be authored refuses the request (SEAM-16 INV-EXT-18), never runs receiptless.
fn prior_gate(
    resolver: &Resolver,
    b: &Bound,
    hook: &str,
    answered: Option<u64>,
) -> Result<Option<super::receipts::PriorGate>, (RpcStatus, ErrorCode)> {
    let internal = (RpcStatus::Internal, nv_stx_errors::err::ERR_INTERNAL);
    let Some(node) = resolver.node() else {
        return Ok(None);
    };
    let book = super::receipts::ReceiptBook::for_binding(node, b).ok_or(internal)?;
    Ok(Some(super::receipts::PriorGate {
        book: Arc::new(book),
        hook: HookId::from_name(hook).ok_or(internal)?,
        answered,
    }))
}

/// S3.4 T5 (SEAM-21 INV-ADM-48): each bound bucket's `plugin_jobs` held by this process's PUTs in flight. A PUT whose
/// plans run a binding's worker takes one slot before any byte is staged and holds it until its publication ends; the
/// slot returns on every exit, a refusal, a panic or a cancelled client included ([`JobSlot`]'s `Drop`).
#[derive(Debug, Default)]
pub(crate) struct ProcessingSlots(Mutex<HashMap<BucketId, u64>>);

impl ProcessingSlots {
    /// One slot of `bucket` under the ceiling `max` (`None`: unlimited, still counted), or `None` when its PUTs
    /// already hold `max`.
    pub(crate) fn take(&self, bucket: BucketId, max: Option<u64>) -> Option<JobSlot<'_>> {
        // SEAM-21 INV-ADM-48: §3.11 interim: share = ceiling per node (exact on one card; N nodes admit up to N x Max)
        let mut held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let n = held.entry(bucket).or_insert(0);
        if max.is_some_and(|m| *n >= m) {
            return None;
        }
        *n += 1;
        Some(JobSlot {
            slots: self,
            bucket,
        })
    }

    /// The slots `bucket`'s PUTs hold now.
    pub(crate) fn held(&self, bucket: BucketId) -> u64 {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&bucket)
            .copied()
            .unwrap_or(0)
    }
}

/// One PUT's `plugin_jobs` slot; dropping it returns the slot.
#[derive(Debug)]
pub(crate) struct JobSlot<'a> {
    slots: &'a ProcessingSlots,
    bucket: BucketId,
}

impl Drop for JobSlot<'_> {
    fn drop(&mut self) {
        let mut held = self.slots.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = held.get_mut(&self.bucket) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                held.remove(&self.bucket);
            }
        }
    }
}

/// (S3.4 T5) A gated write's one records read on a resolving host: its hooks' plans and, when any runs a binding's
/// worker, the bucket's `plugin_jobs` ceiling (`None` when no plan runs).
pub(crate) struct GateRead<const N: usize> {
    plans: Plans<N>,
    jobs: Option<Result<Option<u64>, NvStxError>>,
}

/// A PutObject's read: the `put.admit`, (S3.8) `put.inspect` and `object.pre-publish` plans.
pub(crate) type PutRead = GateRead<3>;

/// A CompleteMultipartUpload's read: the `put.admit`, `put.inspect`, `multipart.part-ready` and `object.pre-publish`
/// plans (S3.3: the first three refuse it, [`complete_pre_publish_resolved`]).
pub(crate) type CompleteRead = GateRead<4>;

/// (S3.4 T5, SEAM-21 INV-ADM-48) One records read for `hooks` and, when a plan runs a binding's worker, one of the
/// bucket's `plugin_jobs` slots, taken before any worker call or staged byte and held by the caller until its
/// publication ends. At the ceiling: `ADM_RATE_LIMITED` (503 SlowDown); an unreadable ceiling refuses with its read's
/// code (never unlimited); no plan runs: no slot and no ceiling read.
fn plans_and_slot<'r, M: MetadataAuthority, const N: usize>(
    resolver: &'r Resolver,
    md: &M,
    block_on: impl FnOnce(Pin<&mut dyn Future<Output = GateRead<N>>>) -> GateRead<N>,
    ctx: &RequestContext,
    hooks: [u32; N],
) -> Result<(PlanSet<N>, Option<JobSlot<'r>>), (RpcStatus, ErrorCode)> {
    let (Some(b), Ok(scope)) = (
        ctx.bucket(),
        MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo),
    ) else {
        return Err((RpcStatus::Internal, nv_stx_errors::err::ERR_INTERNAL));
    };
    let bucket = b.bucket;
    let read = block_on(std::pin::pin!(async {
        let plans = binding_gate::resolved_plans(md, &scope, bucket, hooks).await;
        let runs = matches!(&plans, Ok(p) if p.iter().any(|(plan, _)| matches!(plan, Plan::Run)));
        let jobs = if runs {
            Some(nv_stx_object_io::pipeline::quota::plugin_jobs_ceiling(md, ctx, bucket).await)
        } else {
            None
        };
        GateRead { plans, jobs }
    }));
    let plans = read.plans.map_err(|e| (RpcStatus::Failed, e.code()))?;
    // SEAM-21 INV-ADM-48: plugin_jobs at B only (interim; N/P and the principal chain owed)
    let slot = match read.jobs {
        None => None,
        Some(Err(e)) => return Err((RpcStatus::Failed, e.code())),
        Some(Ok(max)) => Some(
            resolver
                .jobs()
                .take(bucket, max)
                .ok_or((RpcStatus::Failed, adm::ADM_RATE_LIMITED))?,
        ),
    };
    Ok((plans, slot))
}
/// (S2.7 3e) A PutObject's gates on a resolving host (a product start, [`Resolver`]): one read of the bucket's records
/// gives the `put.admit`, `put.inspect` and `object.pre-publish` plans; `put.admit` runs on the bound binding's worker,
/// then `put` runs with the gates the other two plans install ([`Gates`]; S3.8: put.inspect at W2 on the first window,
/// under the binding's own key and settings; a worker that cannot inspect a window refuses, never skips). S3.3 G6: the
/// release needs the receipts of `put.admit` and `put.inspect` for the candidate as well as pre-publish's. Every
/// refusal answers before `put` is called, so no byte is staged (D36 (c)); an unbound bucket runs no gate. `pinned`:
/// the dispatch's pinned binding generation ([`worker_of`]).
///
/// S3.4 T5 (SEAM-21 INV-ADM-48): when a plan runs a binding's worker, the PUT first takes one of the bucket's
/// `plugin_jobs` slots ([`ProcessingSlots`]) and holds it through `put`, so its processing is reserved at admission. At
/// the ceiling it is refused `ADM_RATE_LIMITED` (503 SlowDown, a concurrency share exhausted), before any worker call or
/// staged byte; a ceiling that cannot be read refuses it with the read's code (never read as unlimited). An unbound
/// bucket takes no slot.
///
/// # Errors
/// The refusal's status and registered code.
pub(crate) fn then_put_resolved<M: MetadataAuthority, R>(
    resolver: &Resolver,
    md: &M,
    block_on: impl FnOnce(Pin<&mut dyn Future<Output = PutRead>>) -> PutRead,
    ctx: &RequestContext,
    pinned: u64,
    t: &px::PutTarget,
    put: impl FnOnce(Gates) -> R,
) -> Result<R, (RpcStatus, ErrorCode)> {
    then_put_resolved_audited(None, resolver, md, block_on, ctx, pinned, t, put)
}

/// [`then_put_resolved`], whose refusal is also handed to `audit` as `ext.hook.denied` (S3.7: a refused hook is audited
/// on the resolver path as on the gate path, [`then_put_audited`]): a refusal of the records read, of the `put.admit`
/// plan or of its bound worker is the `put.admit` hook's, one of the `put.inspect` or `object.pre-publish` plan that
/// hook's. The `plugin_jobs` ceiling's `ADM_RATE_LIMITED` (S3.4 T5) is admission, not a hook's refusal, and is not
/// handed over. The refusal returned is exactly `then_put_resolved`'s, whatever the hand-over does, and an admitted PUT
/// hands nothing over.
///
/// # Errors
/// The refusal's status and registered code.
#[allow(
    clippy::too_many_arguments,
    reason = "then_put_resolved's inputs, one each, and the audit sink"
)]
pub(crate) fn then_put_resolved_audited<M: MetadataAuthority, R>(
    audit: Option<&dyn super::hook_denied::DenialSink>,
    resolver: &Resolver,
    md: &M,
    block_on: impl FnOnce(Pin<&mut dyn Future<Output = PutRead>>) -> PutRead,
    ctx: &RequestContext,
    pinned: u64,
    t: &px::PutTarget,
    put: impl FnOnce(Gates) -> R,
) -> Result<R, (RpcStatus, ErrorCode)> {
    let denied = |hook: &'static str| {
        move |e: (RpcStatus, ErrorCode)| {
            super::hook_denied::record(audit, ctx, hook, e.1);
            e
        }
    };
    let admit_denied = denied(super::hook_denied::PUT_ADMIT);
    let ([admit, inspect, pre], _slot) = plans_and_slot(
        resolver,
        md,
        block_on,
        ctx,
        [
            binding_gate::PUT_ADMIT,
            binding_gate::PUT_INSPECT,
            binding_gate::PRE_PUBLISH,
        ],
    )
    .map_err(|e| {
        if e.1 == adm::ADM_RATE_LIMITED {
            e
        } else {
            admit_denied(e)
        }
    })?;
    let mut prior = Vec::new();
    if let Some((w, b)) = worker_of(resolver, admit, pinned).map_err(admit_denied)? {
        run_bound(&w, Some(w.release()), false, ctx, t, Some(&b)).map_err(admit_denied)?;
        prior.extend(prior_gate(resolver, &b, "put.admit", Some(0)).map_err(admit_denied)?);
    }
    // the same shape as pre-publish: the binding's worker, a required gate (a failure refuses, never a pass); S3.3 G6:
    // its receipt is checked at the release, so it mints none of its own here
    let inspect_denied = denied(super::hook_denied::PUT_INSPECT);
    let put_inspect = match worker_of(resolver, inspect, pinned).map_err(inspect_denied)? {
        Some((w, b)) => {
            // answered when it continues on the PUT's first window (`PutExec::inspected`)
            prior.extend(prior_gate(resolver, &b, "put.inspect", None).map_err(inspect_denied)?);
            Some(PrePublishGate {
                gate: Arc::new(w),
                package: b.release,
                optional: false,
                receipts: None,
            })
        }
        None => None,
    };
    let pre_publish =
        pre_publish_of(resolver, pre, pinned).map_err(denied(super::hook_denied::PRE_PUBLISH))?;
    Ok(put(Gates {
        pre_publish,
        put_inspect,
        prior,
    }))
}

/// (S2.7 3e) A CompleteMultipartUpload's `object.pre-publish` gate on a resolving host, from the bucket's records.
/// `pinned`: the dispatch's pinned binding generation ([`worker_of`]).
///
/// S3.4 T5 (SEAM-21 INV-ADM-48, the XO's MAJOR on review M1): a Complete whose plan runs a binding's worker takes one
/// of the bucket's `plugin_jobs` slots at admission, exactly as a PutObject does ([`then_put_resolved`]), so multipart
/// is no way around the quota: at the ceiling it is refused `ADM_RATE_LIMITED` (503 SlowDown) before anything is
/// assembled or published. The caller holds the returned slot until the Complete's publication ends; dropping it
/// returns the slot on every exit.
///
/// S3.3 (review M1 of #3262, the XO's MAJOR): the same read gives the bucket's `put.admit`, `put.inspect` and
/// `multipart.part-ready` plans. [`create_upload_resolved`] refused the upload's create while any of them ran, so the
/// gate set the upload was created under had none; if one runs now, a binding was added after the create and its
/// required gate never saw this upload's bytes. The Complete is refused exactly as such a create is (`EXT_UNSUPPORTED`,
/// or the plan's own refusal), before anything is assembled or published, never completed past the gate.
///
/// # Errors
/// The refusal's status and registered code.
pub(crate) fn complete_pre_publish_resolved<'r, M: MetadataAuthority>(
    resolver: &'r Resolver,
    md: &M,
    block_on: impl FnOnce(Pin<&mut dyn Future<Output = CompleteRead>>) -> CompleteRead,
    ctx: &RequestContext,
    pinned: u64,
) -> Result<(Option<PrePublishGate>, Option<JobSlot<'r>>), (RpcStatus, ErrorCode)> {
    complete_pre_publish_resolved_audited(None, resolver, md, block_on, ctx, pinned)
}

/// [`complete_pre_publish_resolved`], whose refusal (the records read or the `object.pre-publish` plan) is also handed
/// to `audit` as that hook's `ext.hook.denied` (S3.7); the `plugin_jobs` ceiling's `ADM_RATE_LIMITED` is admission
/// and is not handed over. The refusal returned is unchanged, and a gate or no gate hands nothing over. A refusal
/// because a `put.admit`, `put.inspect` or `multipart.part-ready` plan runs (S3.3 M1) is not `object.pre-publish`'s
/// and is not handed over.
///
/// # Errors
/// The refusal's status and registered code.
pub(crate) fn complete_pre_publish_resolved_audited<'r, M: MetadataAuthority>(
    audit: Option<&dyn super::hook_denied::DenialSink>,
    resolver: &'r Resolver,
    md: &M,
    block_on: impl FnOnce(Pin<&mut dyn Future<Output = CompleteRead>>) -> CompleteRead,
    ctx: &RequestContext,
    pinned: u64,
) -> Result<(Option<PrePublishGate>, Option<JobSlot<'r>>), (RpcStatus, ErrorCode)> {
    let denied = |e: (RpcStatus, ErrorCode)| {
        if e.1 != adm::ADM_RATE_LIMITED {
            super::hook_denied::record(audit, ctx, super::hook_denied::PRE_PUBLISH, e.1);
        }
        e
    };
    let ([admit, inspect, part, pre], slot) = plans_and_slot(
        resolver,
        md,
        block_on,
        ctx,
        [
            binding_gate::PUT_ADMIT,
            binding_gate::PUT_INSPECT,
            binding_gate::PART_READY,
            binding_gate::PRE_PUBLISH,
        ],
    )
    .map_err(denied)?;
    unhosted_on_uploads([admit.0, inspect.0, part.0])?;
    let pre = pre_publish_of(resolver, pre, pinned).map_err(denied)?;
    Ok((pre, slot))
}

/// S3.3: whether an upload may be created or completed under `plans`, the bucket's `put.admit`, `put.inspect` and
/// `multipart.part-ready` plans, none of which runs on an upload's parts on a resolving host yet: `Err` with the first
/// plan's own refusal, else `EXT_UNSUPPORTED` (`NotImplemented` 501) when one runs (a required gate never disappears
/// from the pipeline, SEAM-16 INV-EXT-18).
fn unhosted_on_uploads(plans: [Plan; 3]) -> Result<(), (RpcStatus, ErrorCode)> {
    let mut out = Ok(());
    for plan in plans {
        match plan {
            Plan::NoRecords | Plan::Empty => {}
            Plan::Refuse(c) => return Err((RpcStatus::Failed, c)),
            Plan::Run => out = Err((RpcStatus::Failed, ext::EXT_UNSUPPORTED)),
        }
    }
    out
}

/// (S2.7 3e, the XO's fail-closed ruling on review M1) Whether a CreateMultipartUpload may start on a resolving host.
/// No hook covers a multipart upload's parts yet (no part-ready runner; a Complete runs `object.pre-publish` and refuses
/// the other three), so an upload would carry bytes past `put.admit` (or, S3.8, past `put.inspect`): a bucket whose
/// `put.admit` or `put.inspect` plan runs refuses the create with `EXT_UNSUPPORTED` (`NotImplemented` 501). S3.3: so
/// does one whose `multipart.part-ready` plan runs, since it does not run on an upload's parts on a resolving host yet (a
/// required gate never disappears from the pipeline). The plan's own refusal and a failed records read refuse too
/// (SEAM-16 INV-EXT-18); an unbound bucket, or one bound to other hooks only, runs `create` as before, with no lookup,
/// launch or worker RPC (INV-EXT-38). Every refusal answers before `create` is called, so no upload is stored.
///
/// # Errors
/// The refusal's status and registered code.
pub(crate) fn create_upload_resolved<M: MetadataAuthority, R>(
    md: &M,
    block_on: impl FnOnce(Pin<&mut dyn Future<Output = Plans<3>>>) -> Plans<3>,
    ctx: &RequestContext,
    create: impl FnOnce() -> R,
) -> Result<R, (RpcStatus, ErrorCode)> {
    let plans = resolved(
        md,
        ctx,
        [
            binding_gate::PUT_ADMIT,
            binding_gate::PUT_INSPECT,
            binding_gate::PART_READY,
        ],
        block_on,
    )?;
    // S3.3: a bound put.inspect or multipart.part-ready gate has no hosted runner on a multipart upload either, so it
    // refuses the create exactly as put.admit does; a refusal wins over EXT_UNSUPPORTED, read in hook order
    unhosted_on_uploads(plans.map(|(plan, _)| plan)).map(|()| create())
}

/// (S2.7 3e) A GET's `get.admit` on a resolving host, on the resolved version's `view`: the bucket's records decide,
/// and a bound binding's worker answers (SEAM-16 INV-EXT-23: before any transfer authority).
///
/// # Errors
/// The refusal's status and registered code.
pub(crate) fn get_admit_resolved<M: MetadataAuthority>(
    resolver: &Resolver,
    md: &M,
    block_on: impl FnOnce(Pin<&mut dyn Future<Output = Plans<1>>>) -> Plans<1>,
    ctx: &RequestContext,
    pinned: u64,
    view: MetadataView<'_>,
) -> Result<(), (RpcStatus, ErrorCode)> {
    let [plan] = resolved(md, ctx, [binding_gate::GET_ADMIT], block_on)?;
    match worker_of(resolver, plan, pinned)? {
        Some((w, b)) => run_view_bound(
            &w,
            Some(w.release()),
            false,
            ctx,
            "get.admit",
            view,
            Some(&b),
        ),
        None => Ok(()),
    }
}

/// The PutObject arm's gate step (WP-D1-07 task 3). The bucket's stored `PluginBinding` records decide first
/// ([`super::binding_gate`], step (2b)): the gate runs, the PUT takes the empty plan (SEAM-16 INV-EXT-38), or it is
/// refused with the plan's code. A bucket with no records keeps the interim rule: with the bed's `list`, `put.admit`
/// runs when the bucket is listed, its name read from its stored `BucketRecord` ([`GateBuckets::bound`]); with no
/// list, it always runs. A records read that fails refuses the PUT with its code; a context with no bucket, or a scope
/// that cannot be built, gates the PUT (fail closed, INV-EXT-18). The tests' form of [`admit_pinned`], with no
/// dispatch pin to compare.
#[cfg(test)]
pub(crate) async fn admit<M: MetadataAuthority>(
    gate: &dyn HookDispatcher,
    package: Option<[u8; 32]>,
    optional: bool,
    list: Option<&GateBuckets>,
    md: &M,
    ctx: &RequestContext,
    t: &px::PutTarget,
) -> Result<(), (RpcStatus, ErrorCode)> {
    admit_pinned(gate, package, optional, list, md, ctx, None, t).await
}

/// [`admit`] with the dispatch's pinned binding generation (`pinned`, S3.3 task 6, XO MAJOR on #2912 review M1): when
/// the bucket's own records bind the gate, it runs only when the pin equals the bucket's head-row generation, so a
/// dev-gate bed whose binding was disabled and enabled (head generation above `[dev_gate] binding_generation`) is still
/// served, and a pin below the head is refused `StaleGeneration` (SEAM-16 INV-EXT-22).
#[allow(
    clippy::too_many_arguments,
    reason = "the gate step's inputs, one each"
)]
pub(crate) async fn admit_pinned<M: MetadataAuthority>(
    gate: &dyn HookDispatcher,
    package: Option<[u8; 32]>,
    optional: bool,
    list: Option<&GateBuckets>,
    md: &M,
    ctx: &RequestContext,
    pinned: Option<u64>,
    t: &px::PutTarget,
) -> Result<(), (RpcStatus, ErrorCode)> {
    let (Some(b), Ok(scope)) = (
        ctx.bucket(),
        MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo),
    ) else {
        return run(gate, package, optional, ctx, t);
    };
    let (bound, binding) =
        match super::binding_gate::put_admit_plan(md, &scope, b.bucket, package).await {
            Ok((Plan::NoRecords, _)) => match list {
                Some(list) => (list.bound(md, &scope, b.bucket).await, None),
                None => (true, None),
            },
            Ok((Plan::Empty, _)) => (false, None),
            // SEAM-16 INV-EXT-22: (S3.3 task 6) a bound gate runs only at the head row's generation the lb pinned
            Ok((Plan::Run, Some(b))) if pinned.is_some_and(|p| p != b.set_generation) => {
                tracing::info!(
                    pinned,
                    current = b.set_generation,
                    "exec: stale binding-set pin refused before the dev gate"
                );
                return Err((
                    RpcStatus::StaleGeneration,
                    nv_stx_errors::dm::DM_STALE_GENERATION,
                ));
            }
            // S4.23 slice 1c: the bucket's own binding, its worker launched with the binding's settings
            Ok((Plan::Run, binding)) => (true, binding),
            Ok((Plan::Refuse(c), _)) => return Err((RpcStatus::Failed, c)),
            Err(e) => return Err((RpcStatus::Failed, e.code())),
        };
    if bound {
        run_bound(gate, package, optional, ctx, t, binding.as_ref())
    } else {
        Ok(())
    }
}

/// The binding a `[dev_worker]` worker serves: the bed has no PluginBinding record for it in this slice, so the key is
/// this fixed binding at generation 1 and the configured release digest (SEAM-16 §3.21: one process per key).
#[cfg(feature = "dev-worker")]
pub(crate) const DEV_WORKER_BINDING: [u8; 16] = [0; 16];

/// WP-D1-07 task 2 t2b: the supervised gate over the `[dev_worker]` executable, launched locally (development, never
/// isolation evidence). The worker starts on the first PUT, not here.
///
/// # Errors
/// The launcher's thread could not be started.
#[cfg(feature = "dev-worker")]
pub(crate) fn supervised_gate(
    w: &crate::config::DevWorkerConfig,
) -> std::io::Result<Arc<dyn HookDispatcher>> {
    supervised(w, None).map(|s| s.gate)
}

/// (S3.4) The supervised worker of `w` as both its ports: the `put.admit` gate and the committed feed's observer, one
/// worker process for the binding (SEAM-16 INV-EXT-29).
#[cfg(feature = "dev-worker")]
pub(crate) struct Supervised {
    pub(crate) gate: Arc<dyn HookDispatcher>,
    pub(crate) observe: Arc<dyn super::committed_feed::Observe>,
}

/// (S3.4 T7 follow-up M1) `gate` counting its worker calls in the broker's plugin-work counters `meters`, when the bed
/// assigned a producer (`crate::plugin_metering`); `None` counts nothing (SEAM-25 owner ruling B2).
#[cfg(feature = "dev-worker")]
pub(crate) fn metered<L: nv_stx_extension::supervisor::WorkerLauncher>(
    gate: nv_stx_extension::supervisor::SupervisedGate<L>,
    meters: Option<Arc<nv_stx_extension::broker::meters::PluginMeters>>,
) -> nv_stx_extension::supervisor::SupervisedGate<L> {
    match meters {
        Some(m) => gate.with_meters(m),
        None => gate,
    }
}

/// (S3.4) [`supervised_gate`], with the same supervisor as the committed feed's observer. (S3.4 T7 follow-up M1) With
/// `meters`, every call that reached the worker is counted there ([`metered`]).
#[cfg(feature = "dev-worker")]
pub(crate) fn supervised(
    w: &crate::config::DevWorkerConfig,
    meters: Option<Arc<nv_stx_extension::broker::meters::PluginMeters>>,
) -> std::io::Result<Supervised> {
    use nv_stx_extension::supervisor::{LocalDevLauncher, SupervisedGate, WorkerKey};
    let key = WorkerKey {
        binding: DEV_WORKER_BINDING,
        generation: 1,
        digest: w.release_digest,
        namespace: None,
    };
    // WP-D1-07 t2b-2: with a slot, the worker is a systemd unit (SEAM-16 §12.2), otherwise the local-development launch
    if let Some(slot) = w.slot {
        use nv_stx_extension::sandbox::unit_launch::systemd::{SystemdLauncher, WorkerUnits};
        let launcher = SystemdLauncher::new(
            WorkerUnits::system(crate::workers::POOL),
            slot.get(),
            w.exe.clone(),
        )
        .map_err(|e| std::io::Error::other(format!("{e:?}")))?;
        // S4.23 piece B: the binding's host grant, read at start so a bad file stops the start
        let launcher = match grants(w)? {
            Some(g) => launcher.with_grants(g),
            None => launcher,
        };
        // S3.7: `ext.hook.timeout` and `ext.worker.kill` from the bed fault path (a `dev-failpoints` build only)
        let s = Arc::new(metered(
            super::failpoint::ExtArms::from_env().apply(SupervisedGate::new(launcher, key)),
            meters,
        ));
        return Ok(Supervised {
            gate: s.clone(),
            observe: s,
        });
    }
    // S3.8: the operator's capabilities, as the unit route's grant (`state.private` for a request's correlated state)
    let launcher = LocalDevLauncher::new(w.exe.clone(), w.scratch.clone())?
        .with_capabilities(w.capabilities.clone());
    // S3.9: the local launch applies the same host grant as the unit route (S4.23 piece B)
    let launcher = match grants(w)? {
        Some(g) => launcher.with_grants(g),
        None => launcher,
    };
    let s = Arc::new(metered(
        super::failpoint::ExtArms::from_env().apply(SupervisedGate::new(launcher, key)),
        meters,
    ));
    Ok(Supervised {
        gate: s.clone(),
        observe: s,
    })
}

#[cfg(all(test, feature = "dev-worker"))]
thread_local! {
    /// The address policy [`grants`] gives its webhook egress on this thread instead of the production one.
    static TEST_EGRESS_POLICY: std::cell::RefCell<Option<Arc<dyn nv_stx_net::egress::EgressPolicy>>> =
        const { std::cell::RefCell::new(None) };
}

/// Test build only: runs `f` with every [`grants`] call on this thread giving its webhook egress `policy` in place of
/// the production address policy (which never dials loopback, SEAM-12 INV-NET-28). The destinations, resolver, TLS
/// configuration, clock and grant checks stay the production ones; a harness on a loopback-only host (the merge
/// queue's `unshare -rn` leg) uses it to reach a listener of its own on 127.0.0.1.
#[cfg(all(test, feature = "dev-worker"))]
pub(crate) fn with_test_egress_policy<R>(
    policy: Arc<dyn nv_stx_net::egress::EgressPolicy>,
    f: impl FnOnce() -> R,
) -> R {
    struct Reset(Option<Arc<dyn nv_stx_net::egress::EgressPolicy>>);
    impl Drop for Reset {
        fn drop(&mut self) {
            let old = self.0.take();
            TEST_EGRESS_POLICY.with(|t| *t.borrow_mut() = old);
        }
    }
    let _reset = Reset(TEST_EGRESS_POLICY.with(|t| t.borrow_mut().replace(policy)));
    f()
}

/// (S4.23 piece B) The worker unit's host grant from `[dev_worker]`: the operator's capabilities, and an egress to the
/// webhook destinations of the namespace each launch's key names (a key with no namespace gets none). The key files
/// and trust anchors are read here, once, at start, by the broker's reader: a bad file stops the start, so no worker
/// ever runs without the grant it was configured with. `None`: no capabilities, so no grant (every host call denied).
#[cfg(feature = "dev-worker")]
pub(crate) fn grants(
    w: &crate::config::DevWorkerConfig,
) -> std::io::Result<Option<nv_stx_extension::sandbox::unit_launch::systemd::GrantResolver>> {
    use nv_stx_extension::broker::egress::{Egress, WebhookEgress};
    use nv_stx_extension::sandbox::unit_launch::HostGrant;
    use nv_stx_extension::supervisor::WorkerKey;
    use nv_stx_types::id::{BindingId, NamespaceId};
    const DEV_WORKER_TABLE: &str = "dev_worker";
    if w.capabilities.is_empty() {
        return Ok(None);
    }
    let reach = match &w.webhooks {
        None => None,
        Some(h) => Some(super::resolver::webhook_reach(DEV_WORKER_TABLE, h)?),
    };
    // test build only: a harness's address policy (`with_test_egress_policy`) in place of the production one
    #[cfg(test)]
    let reach = reach.map(|(set, mut net)| {
        if let Some(p) = TEST_EGRESS_POLICY.with(|t| t.borrow().clone()) {
            net.policy = p;
        }
        (set, net)
    });
    let capabilities = w.capabilities.clone();
    Ok(Some(Arc::new(move |key: &WorkerKey| {
        // SEAM-16 INV-EXT-15: the egress is scoped to the namespace the request or event named, never another
        let egress = match (&reach, key.namespace) {
            (Some((set, net)), Some(ns)) => NamespaceId::from_bytes(ns)
                .ok()
                .zip(BindingId::from_bytes(key.binding).ok())
                .map(|(ns, binding)| {
                    Box::new(WebhookEgress::new(
                        Arc::clone(set),
                        binding,
                        ns,
                        net.clone(),
                    )) as Box<dyn Egress>
                }),
            _ => None,
        };
        Some(HostGrant::of(&capabilities, egress))
    })))
}

/// Runs `put.admit` for the PutObject `t` under `ctx`; `Err` is the refusal's status and registered code. With
/// `package` (a provider answers the gate), the call is recorded as the Dispatch's `ext.hook` span (WP-D1-07 task 6,
/// span table of SEAM-18 §3.14): hook, package digest, binding generation, mode and outcome. Without one (the
/// zero-plugin host) no hook runs and nothing is recorded (SEAM-16 INV-EXT-38).
pub(crate) fn run(
    gate: &dyn HookDispatcher,
    package: Option<[u8; 32]>,
    optional: bool,
    ctx: &RequestContext,
    t: &px::PutTarget,
) -> Result<(), (RpcStatus, ErrorCode)> {
    run_bound(gate, package, optional, ctx, t, None)
}

/// [`run`] under the bucket's own binding `binding`, when its records name one (S4.23 slice 1c).
fn run_bound(
    gate: &dyn HookDispatcher,
    package: Option<[u8; 32]>,
    optional: bool,
    ctx: &RequestContext,
    t: &px::PutTarget,
    binding: Option<&Bound>,
) -> Result<(), (RpcStatus, ErrorCode)> {
    // no allocation for a PUT without x-amz-meta-* (the common case)
    let md: Vec<(&[u8], &[u8])> = t
        .user_metadata
        .iter()
        .map(|e| (e.name.as_slice(), e.value.as_slice()))
        .collect();
    let view = MetadataView {
        content_type: &t.content_type,
        user_metadata: &md,
    };
    run_view_bound(gate, package, optional, ctx, "put.admit", view, binding)
}

/// Runs the metadata gate `hook` (`put.admit`, or `get.admit` on a GET's resolved version, WP-D2-03 task 8) on `view`
/// under `ctx`, as [`run`] describes; `Err` is the refusal's status and registered code. An `optional` gate's failure is
/// skipped ([`skips`]).
pub(crate) fn run_view(
    gate: &dyn HookDispatcher,
    package: Option<[u8; 32]>,
    optional: bool,
    ctx: &RequestContext,
    hook: &'static str,
    view: MetadataView<'_>,
) -> Result<(), (RpcStatus, ErrorCode)> {
    run_view_bound(gate, package, optional, ctx, hook, view, None)
}

/// The GET arm's `get.admit` (WP-D2-03 task 8; SEAM-16 §3.9 0x0009, INV-EXT-23, INV-EXT-22): the gate `g` sees the
/// resolved version's stored `head` (its Content-Type and user metadata, no body, INV-EXT-32). `Err` is the refusal's
/// status and registered code, which the GET arm answers before `Accepted`, so no transfer authority and no byte is
/// issued.
pub(crate) fn run_get_admit(
    g: &super::pre_publish::PrePublishGate,
    ctx: &RequestContext,
    head: &nv_stx_object_io::pipeline::get::GetHead,
) -> Result<(), (RpcStatus, ErrorCode)> {
    let md: Vec<(&[u8], &[u8])> = head
        .user_metadata
        .iter()
        .map(|(n, v)| (n.as_slice(), v.as_slice()))
        .collect();
    let view = MetadataView {
        content_type: &head.content_type,
        user_metadata: &md,
    };
    run_view(
        &*g.gate,
        Some(g.package),
        g.optional,
        ctx,
        "get.admit",
        view,
    )
}

/// [`run_view`] under the bucket's own binding `binding`, when its records name one (S4.23 slice 1c).
fn run_view_bound(
    gate: &dyn HookDispatcher,
    package: Option<[u8; 32]>,
    optional: bool,
    ctx: &RequestContext,
    hook: &'static str,
    view: MetadataView<'_>,
    binding: Option<&Bound>,
) -> Result<(), (RpcStatus, ErrorCode)> {
    let Some(package) = package else {
        return gate_answer(gate, ctx, hook, view, binding);
    };
    let timer = super::spans::Timer::start();
    let answer = gate_answer(gate, ctx, hook, view, binding);
    let skipped = skips(optional, &answer);
    let outcome = match &answer {
        _ if skipped => "skipped",
        Ok(()) => "continue",
        Err((_, c)) => nv_stx_errors::registry::lookup(*c).map_or("ERR_INTERNAL", |e| e.name()),
    };
    timer.end_hook(
        super::spans::HookSpan {
            hook,
            package,
            mode: "sync",
            outcome,
            // S3.7 gap 1: the bucket's own binding's generation on the bound path, unknown (null) otherwise
            binding_generation: binding.map(|b| b.generation),
            receipt: None,
            release: None,
        },
        answer.is_ok(),
    );
    if skipped {
        skipped_warn(hook, &answer);
        return Ok(());
    }
    answer
}

/// SEAM-16 §3.10.4 `skip-on-timeout` (WP-D2-03 task 5): whether the refusal `out` of an `optional` gate is skipped. A
/// failure that raises no question of who answered is: the worker missed its deadline or crashed, the plugin raised
/// its typed author error, or no provider socket exists. `EXT_PROVIDER_UNAVAILABLE` never is (XO HIGH, fail closed):
/// it carries every identity or authentication failure on the provider socket (a wrong account, a `HELLO` that fails
/// a check, an impostor), a refused session and a reply that breaks the family's contract, and refuses optional or
/// not. An answer (a veto, an indeterminate, an outcome the request cannot apply) and an internal fault never skip, and
/// a required gate (`deny`, the default) never skips. A skip grants no security permission: the request goes on
/// exactly as it would with no gate bound.
pub(crate) fn skips<T>(optional: bool, out: &Result<T, (RpcStatus, ErrorCode)>) -> bool {
    const SKIPPED: [ErrorCode; 4] = [
        ext::EXT_HOOK_TIMEOUT,
        ext::EXT_WORKER_CRASHED,
        ext::EXT_HOOK_ERROR,
        ext::EXT_PROVIDER_MISSING,
    ];
    optional && matches!(out, Err((RpcStatus::Failed, c)) if SKIPPED.contains(c))
}

/// The log line of a skipped optional gate: its hook and the failure skipped (SEAM-18 fields).
pub(crate) fn skipped_warn<T>(hook: &'static str, out: &Result<T, (RpcStatus, ErrorCode)>) {
    if let Err((_, c)) = out {
        tracing::warn!(
            hook,
            err.code = %c,
            "exec: an optional gate failed and was skipped (skip-on-timeout; no permission granted)"
        );
    }
}

/// The gate's answer for `view`, as [`run_view`] returns it.
fn gate_answer(
    gate: &dyn HookDispatcher,
    ctx: &RequestContext,
    hook: &'static str,
    view: MetadataView<'_>,
    binding: Option<&Bound>,
) -> Result<(), (RpcStatus, ErrorCode)> {
    let Some(hook) = HookId::from_name(hook) else {
        return Err((RpcStatus::Internal, nv_stx_errors::err::ERR_INTERNAL));
    };
    let answer = match binding {
        Some(b) => gate.metadata_gate_bound(
            ctx,
            hook,
            view,
            PUT_ADMIT_DEADLINE,
            BindingRef {
                binding: b.binding,
                generation: b.generation,
                settings_json: b.settings.as_deref(),
            },
        ),
        None => gate.metadata_gate(ctx, hook, view, PUT_ADMIT_DEADLINE),
    };
    match answer {
        Ok(GateOutcome::Continue) => Ok(()),
        // SEAM-16 INV-EXT-18: a veto refuses; so does an outcome a PUT or GET cannot apply yet (a restriction or a
        // required profile has no enforcement point here), never a pass
        Ok(_) => Err((RpcStatus::Failed, ext::EXT_HOOK_DENIED)),
        // SEAM-16 INV-EXT-39: a missing or failed provider is an explicit error, never a fallback to no gate
        Err(e) => Err((RpcStatus::Failed, gate_failure(e))),
    }
}

/// A gate step's answer: `Err` is the refusal's status and registered code.
pub(crate) type GateAnswer = Result<(), (RpcStatus, ErrorCode)>;

/// `put.admit`, then the PUT arm `put`, which is the first to read the Dispatch stream (D36 (c): its early windows
/// included). A Deny or a failed gate answers without calling `put`, so no held window ever reaches a hook, worker or
/// transform before Continue (nv-stx6's SEAM-16 condition); the refused stream's held windows are wiped when it drops.
///
/// The gate step (WP-D1-07 task 3 (2b)): with `bound` (a gate provider is configured), [`admit`] over `md` (the
/// bucket's stored binding records decide, else the bed's list, else the gate runs), driven to completion by
/// `block_on`; without it, [`run`] (the zero-plugin host, no metadata read). Either way `put` runs only after the step
/// answered `Ok`. `optional` (WP-D2-03 task 5) makes the gate `skip-on-timeout` instead of `deny`.
#[allow(
    clippy::too_many_arguments,
    reason = "the gate step's inputs, one each"
)]
pub(crate) fn then_put<M: MetadataAuthority, R>(
    gate: &dyn HookDispatcher,
    package: Option<[u8; 32]>,
    optional: bool,
    bound: Option<(Option<&GateBuckets>, &M)>,
    block_on: impl FnOnce(Pin<&mut dyn Future<Output = GateAnswer>>) -> GateAnswer,
    ctx: &RequestContext,
    pinned: u64,
    t: &px::PutTarget,
    put: impl FnOnce() -> R,
) -> Result<R, (RpcStatus, ErrorCode)> {
    match bound {
        None => run(gate, package, optional, ctx, t)?,
        Some((list, md)) => block_on(std::pin::pin!(admit_pinned(
            gate,
            package,
            optional,
            list,
            md,
            ctx,
            Some(pinned),
            t
        )))?,
    }
    Ok(put())
}

/// [`then_put`], whose refusal is also handed to `audit` as `ext.hook.denied` (S3.7 task 4b; [`super::hook_denied`]):
/// the refusal returned is exactly `then_put`'s, whatever the hand-over does, and an admitted PUT hands nothing over.
#[allow(
    clippy::too_many_arguments,
    reason = "then_put's inputs, one each, and the audit sink"
)]
pub(crate) fn then_put_audited<M: MetadataAuthority, R>(
    audit: Option<&dyn super::hook_denied::DenialSink>,
    gate: &dyn HookDispatcher,
    package: Option<[u8; 32]>,
    optional: bool,
    bound: Option<(Option<&GateBuckets>, &M)>,
    block_on: impl FnOnce(Pin<&mut dyn Future<Output = GateAnswer>>) -> GateAnswer,
    ctx: &RequestContext,
    pinned: u64,
    t: &px::PutTarget,
    put: impl FnOnce() -> R,
) -> Result<R, (RpcStatus, ErrorCode)> {
    let out = then_put(
        gate, package, optional, bound, block_on, ctx, pinned, t, put,
    );
    if let Err((_, c)) = &out {
        super::hook_denied::record(audit, ctx, super::hook_denied::PUT_ADMIT, *c);
    }
    out
}

/// The registered code a failed gate refuses with: a missing provider, a worker that missed its deadline or crashed
/// (WP-D1-07 task 7, both `gate_indeterminate`), and every other failure as unavailable. All of them refuse.
pub(crate) fn gate_failure(e: ExtError) -> ErrorCode {
    match e {
        ExtError::ProviderMissing => ext::EXT_PROVIDER_MISSING,
        ExtError::HookTimeout => ext::EXT_HOOK_TIMEOUT,
        ExtError::WorkerCrashed => ext::EXT_WORKER_CRASHED,
        // WP-D2-04 slice 5: a provider's binding or capability refusal keeps its own code (a failed gate still never
        // reports the veto's EXT_HOOK_DENIED)
        ExtError::BindingSuspended => ext::EXT_BINDING_SUSPENDED,
        ExtError::BindingRevoked => ext::EXT_BINDING_REVOKED,
        ExtError::CapabilityDenied => ext::EXT_CAPABILITY_DENIED,
        _ => ext::EXT_PROVIDER_UNAVAILABLE,
    }
}

// S4.23 piece B: the worker unit's host grant from `[dev_worker]`
#[cfg(all(test, feature = "dev-worker"))]
mod grant_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_gate_keeps_its_cause_and_never_passes() {
        assert_eq!(gate_failure(ExtError::HookTimeout), ext::EXT_HOOK_TIMEOUT);
        assert_eq!(
            gate_failure(ExtError::WorkerCrashed),
            ext::EXT_WORKER_CRASHED
        );
        assert_eq!(
            gate_failure(ExtError::ProviderMissing),
            ext::EXT_PROVIDER_MISSING
        );
        assert_eq!(
            gate_failure(ExtError::HookError),
            ext::EXT_PROVIDER_UNAVAILABLE
        );
        assert_eq!(
            gate_failure(ExtError::ProviderUnavailable),
            ext::EXT_PROVIDER_UNAVAILABLE
        );
        // WP-D2-04 slice 5: the binding and capability refusals keep their own codes
        assert_eq!(
            gate_failure(ExtError::BindingRevoked),
            ext::EXT_BINDING_REVOKED
        );
        assert_eq!(
            gate_failure(ExtError::BindingSuspended),
            ext::EXT_BINDING_SUSPENDED
        );
        assert_eq!(
            gate_failure(ExtError::CapabilityDenied),
            ext::EXT_CAPABILITY_DENIED
        );
        // every failure maps to a registered EXT code that is not the veto's: a failed gate is never a Deny
        for e in ExtError::ALL {
            let c = gate_failure(e);
            assert_ne!(c, ext::EXT_HOOK_DENIED, "{e:?}");
            assert!(nv_stx_errors::registry::lookup(c).is_some(), "{e:?}");
        }
    }

    /// WP-D2-03 task 5 (SEAM-16 §3.10.4): an optional gate skips its failures, never its answers or an internal fault,
    /// and a required gate never skips (DENY halves); a pass is not a skip.
    #[test]
    fn only_an_optional_gate_s_failures_are_skipped() {
        let refused = |s, c| -> Result<(), (RpcStatus, ErrorCode)> { Err((s, c)) };
        for c in [
            ext::EXT_HOOK_TIMEOUT,
            ext::EXT_WORKER_CRASHED,
            ext::EXT_HOOK_ERROR,
            ext::EXT_PROVIDER_MISSING,
        ] {
            assert!(skips(true, &refused(RpcStatus::Failed, c)), "{c}");
            assert!(
                !skips(false, &refused(RpcStatus::Failed, c)),
                "required skips {c}"
            );
        }
        // XO HIGH: an identity or authentication failure on the provider socket (a failed HELLO, an impostor) is
        // EXT_PROVIDER_UNAVAILABLE and refuses, optional gate or not
        assert!(
            !skips(
                true,
                &refused(RpcStatus::Failed, ext::EXT_PROVIDER_UNAVAILABLE)
            ),
            "an optional gate skipped a failed HELLO"
        );
        for c in [ext::EXT_HOOK_DENIED, ext::EXT_HOOK_INDETERMINATE] {
            assert!(
                !skips(true, &refused(RpcStatus::Failed, c)),
                "an answer skipped: {c}"
            );
        }
        assert!(!skips(
            true,
            &refused(RpcStatus::Internal, nv_stx_errors::err::ERR_INTERNAL)
        ));
        assert!(!skips(true, &Ok::<(), (RpcStatus, ErrorCode)>(())));
    }
}
