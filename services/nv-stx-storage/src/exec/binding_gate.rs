//! WP-D1-07 task 3, step (2b): a bucket's `put.admit` plan from its stored `PluginBinding` records (SEAM-03 §3.6.11
//! R22/R23, family `0x80`), on the bed (the XO's rulings MED-3 (b) and MED-4 (a), 8 November 2026). The records replace
//! the `[dev_gate] buckets` list ([`super::gate_buckets`]) for every bucket that has them; a bucket without a
//! binding-set head row (generation 0, R23) keeps the list's answer, so a bed seeded before records existed runs as
//! before.
//!
//! One read transaction per PUT: the head row by key, then the bucket's bindings after it (R23: readers never scan the
//! head row), one page of at most [`MAX_SCAN_READ`]. With no head row, one more read of at most one binding: a binding
//! without its head row is `MD_VALUE_MALFORMED` (R23), never "no records". Then, for each binding subscribed to
//! `put.admit` (SEAM-16 §3.7.3):
//! - `Enabled` and `Active`: the gate runs, through this process's provider when the binding pins its release digest;
//!   a binding pinned to any other release refuses the PUT as `EXT_PROVIDER_MISSING` (the selected handler is not here,
//!   never a pass: INV-EXT-39, ADMIN §9.2 L283);
//! - `Enabled` but `Pending` or `Suspended`: a required subscription refuses the PUT as `EXT_PROVIDER_UNAVAILABLE`
//!   (a required gate never fails open, INV-EXT-18); an optional one is skipped;
//! - `Disabled` (`Draining`, `Cancelling`, `Disabled`): no new dispatch, skipped.
//!
//! A refusal wins over a run, and a run over the empty plan. A read that fails, or a full page (the bucket has more
//! bindings than one page shows), refuses the PUT with the read's code: the plan is never guessed (INV-EXT-18).
//!
//! Cost: one head-row read per PUT, and a scan only when the head row exists. Only a `bed-config-source` build with a
//! `[dev_gate]` provider takes this path. Limit (INV-EXT-79 on the bed): with no `[dev_gate]` the PUT arm keeps the
//! zero-plugin host and reads no record, so a benchmark bed's PUT path is unchanged; a binding seeded on such a bed is
//! not enforced, so bindings are seeded only on a dev-gate bed. No product build can create a binding yet.
//!
//! Part 2: the bed's `object.committed` feed ([`super::committed_feed`]) reads the same records for each event's bucket,
//! once per bucket in its page's read transaction ([`committed_plan_in`]), with the same fold for hook `object.committed`: `Run` delivers the event, `Empty` consumes it
//! with no delivery (no binding observes it now: none subscribed, or each one disabled, or optional and not active),
//! `Refuse` holds the partition (an event is never dropped while a binding that must see it cannot), and `NoRecords`
//! keeps the list's answer.
use nv_stx_errors::{ErrorCode, NvStxError, ext};
use nv_stx_metadata::authority::{
    GuardedTxn, MAX_SCAN_READ, MdError, MetadataAuthority, MetadataScope, PluginBindingKey,
    ScopedRange, TxnOptions,
};
use nv_stx_metadata::records::plugin_binding::{
    BindingSetHead, DesiredState, EffectiveState, PluginBinding,
};
use nv_stx_types::id::BucketId;

/// The `put.admit` hook code (SEAM-16 hook catalogue).
pub(crate) const PUT_ADMIT: u32 = 1;
/// The `put.inspect` hook code (SEAM-16 hook catalogue; S3.8 on the product route).
pub(crate) const PUT_INSPECT: u32 = 2;
/// The `multipart.part-ready` hook code (SEAM-16 hook catalogue).
pub(crate) const PART_READY: u32 = 4;
/// The `object.pre-publish` hook code (SEAM-16 hook catalogue).
pub(crate) const PRE_PUBLISH: u32 = 6;
/// The `object.committed` hook code (SEAM-16 hook catalogue).
pub(crate) const OBJECT_COMMITTED: u32 = 8;
/// (S3.9 slice 5a) The `job.requested` hook code (SEAM-16 hook catalogue, 0x0016).
pub(crate) const JOB_REQUESTED: u32 = 22;
/// The `get.admit` hook code (SEAM-16 hook catalogue).
pub(crate) const GET_ADMIT: u32 = 9;

/// Which releases this process serves a binding's hooks from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Serves {
    /// One release: the bed's development gate or worker (`None` in an `Option<[u8; 32]>` caller: no provider).
    One(Option<[u8; 32]>),
    /// (S2.7 3e) Every release, each resolved per binding from the node's release store when it runs
    /// ([`super::resolver`]); a release that is not on this node then refuses `EXT_PROVIDER_MISSING`.
    Resolved,
}

impl Serves {
    /// Whether a binding pinned to `release` runs here.
    fn serves(self, release: [u8; 32]) -> bool {
        match self {
            Serves::One(p) => p == Some(release),
            Serves::Resolved => true,
        }
    }
}

/// What a bucket's records say about one PUT.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Plan {
    /// No binding-set head row: the bucket has no records, and the `[dev_gate]` list decides.
    NoRecords,
    /// Records exist and none runs `put.admit` now: the empty plan (INV-EXT-38).
    Empty,
    /// The gate runs through this process's provider.
    Run,
    /// The PUT is refused with this registered code before any byte is staged.
    Refuse(ErrorCode),
}

/// The plan for a PUT into `bucket`, read from `md` under `scope` (module doc), with the one binding a `Run` runs under
/// (S4.23 slice 1c: the gate's worker is launched with that binding's settings). `package` is the release digest this
/// process's gate provider pins (`None` with no provider: the zero-plugin host).
///
/// # Errors
/// The read's own failure; the caller refuses the PUT with its code.
pub(crate) async fn put_admit_plan<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    bucket: BucketId,
    package: Option<[u8; 32]>,
) -> Result<(Plan, Option<Bound>), MdError> {
    let mut t = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let read = plan_in(&mut t, bucket, Serves::One(package), PUT_ADMIT).await;
    let _ = t.rollback().await;
    read
}

/// (S2.7 3e) The plans of `hooks` for one request into `bucket` on a resolving host ([`Serves::Resolved`]), from one
/// read of its records in one transaction, in `hooks`' order.
///
/// # Errors
/// The read's own failure; the caller refuses the request with its code.
pub(crate) async fn resolved_plans<M: MetadataAuthority, const N: usize>(
    md: &M,
    scope: &MetadataScope,
    bucket: BucketId,
    hooks: [u32; N],
) -> super::put_admit::Plans<N> {
    let mut t = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let read = read_bindings(&mut t, bucket).await;
    let _ = t.rollback().await;
    let read = read?;
    // SEAM-16 INV-EXT-15: the worker's egress namespace is the verified scope's, the one the bindings were read under
    let namespace = scope.namespace_id().map(|n| *n.as_bytes());
    // (S85) and its state store's tenant and bucket: the same scope's, and the bucket the bindings were read from
    let tenant = scope.tenant_id().map(|t| *t.as_bytes());
    let bucket_id = Some(*bucket.as_bytes());
    Ok(hooks.map(|hook| {
        let (plan, b) = plans_of(&read, Serves::Resolved, hook);
        (
            plan,
            b.map(|b| Bound {
                namespace,
                tenant,
                bucket: bucket_id,
                ..b
            }),
        )
    }))
}

/// (S4.23 slices 1b, 1c) The binding a hook runs under: the worker key's binding and generation, and the binding's
/// validated settings (canonical JSON, field 32; `None` for a configless binding). (S3.5 part (c)) With the
/// DestinationGrant its field 17 `output` names, the pointer its derived outputs publish under (`None`: the binding
/// publishes no derived output). `Debug` shows the settings' length only (tenant data).
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Bound {
    pub(crate) binding: [u8; 16],
    pub(crate) generation: u64,
    /// (S2.7 3e) The release the binding pins: the worker key's digest.
    pub(crate) release: [u8; 32],
    pub(crate) settings: Option<Vec<u8>>,
    pub(crate) output: Option<nv_stx_types::id::DestinationGrantId>,
    /// (S3.3, WP-D2-03 tasks 1-2) The bucket's binding-set generation, from the head row of the read that named this
    /// binding (SEAM-03 INV-MD-38): the generation its gate receipts and its version release row record. 0 only for a
    /// binding not named by a stored read ([`bound_from`] alone, tests).
    pub(crate) set_generation: u64,
    /// (S2.7 3e, S4.23 piece B) The namespace of the verified request scope the bindings were read under
    /// ([`resolved_plans`]): the worker key's namespace, which scopes the worker's egress grant (SEAM-16 INV-EXT-15).
    /// `None` until a scope names it; the resolver refuses a `None`, never defaults it.
    pub(crate) namespace: Option<[u8; 16]>,
    /// (S85) The tenant of that same scope, and the bucket the bindings were read from ([`resolved_plans`]): with the
    /// namespace and the binding, what the binding's state store is scoped to. `None` until a scope names them; the
    /// resolver then opens no state store, never a defaulted one.
    pub(crate) tenant: Option<[u8; 16]>,
    pub(crate) bucket: Option<[u8; 16]>,
}

impl Bound {
    /// The binding `b` as a hook runs under it; `None` when a field fails its check. Every stored binding passed R22
    /// on read, so this never fails; a failure is no binding, never a guess (an output grant that fails its check is
    /// never read as "no output").
    pub(crate) fn of(b: &PluginBinding) -> Option<Self> {
        let release = b.release().ok()?;
        let binding = <[u8; 16]>::try_from(b.binding_id.as_slice()).ok()?;
        let output = match &b.output {
            None => None,
            Some(o) => Some(o.grant().ok()?),
        };
        Some(Self {
            binding,
            generation: b.generation,
            release,
            settings: b.settings.clone(),
            output,
            set_generation: 0,
            // the read's scope names it (`resolved_plans`); a binding row never does
            namespace: None,
            tenant: None,
            bucket: None,
        })
    }
}

impl core::fmt::Debug for Bound {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Bound")
            .field("binding", &self.binding)
            .field("generation", &self.generation)
            .field("set_generation", &self.set_generation)
            .field("release", &self.release)
            .field("namespace", &self.namespace)
            .field("tenant", &self.tenant)
            .field("bucket", &self.bucket)
            .field("settings_len", &self.settings.as_ref().map(Vec::len))
            .field("output", &self.output)
            .finish()
    }
}

/// Part 2: what `bucket`'s records say about delivering one `object.committed` (`hook` [`OBJECT_COMMITTED`]) or, (S3.9
/// slice 5a) `job.requested` ([`JOB_REQUESTED`]) event (module doc), read in the caller's transaction `t`: `Run`
/// delivers it through this process's provider (`package`), `Empty` consumes it undelivered, `Refuse` holds it. With
/// the binding it runs under ([`bound_from`]): a binding runs a hook only when it subscribes to that very hook.
///
/// # Errors
/// The read's own failure; the caller holds the event.
pub(crate) async fn committed_plan_in<T: GuardedTxn>(
    t: &mut T,
    bucket: BucketId,
    package: Option<[u8; 32]>,
    hook: u32,
) -> Result<(Plan, Option<Bound>), MdError> {
    plan_in(t, bucket, Serves::One(package), hook).await
}

/// (S4.23 task 5) Part 2 on a resolving host (a product start): the `object.committed` plan of `bucket` over every
/// release, each resolved per binding from the node's release store ([`Serves::Resolved`]), with the binding it runs
/// under keyed to `namespace`, the namespace whose outbox the event was read from (the worker key's namespace, which
/// scopes its egress, SEAM-16 INV-EXT-15). A bucket with no records takes the empty plan: a product host has no
/// `[dev_gate]` list, so nothing is looked up, launched or delivered for it (INV-EXT-38).
///
/// # Errors
/// The read's own failure; the caller holds the event.
pub(crate) async fn committed_plan_resolved_in<T: GuardedTxn>(
    t: &mut T,
    bucket: BucketId,
    namespace: [u8; 16],
) -> Result<(Plan, Option<Bound>), MdError> {
    let (plan, b) = plan_in(t, bucket, Serves::Resolved, OBJECT_COMMITTED).await?;
    let plan = if plan == Plan::NoRecords {
        Plan::Empty
    } else {
        plan
    };
    Ok((
        plan,
        b.map(|b| Bound {
            namespace: Some(namespace),
            ..b
        }),
    ))
}

/// The `hook` plan of one page of a bucket's bindings, with the binding it runs under.
/// - `Run`: the one active binding of this release subscribed to `hook`. Two would need two settings in one worker:
///   the plan becomes `Refuse(EXT_PROVIDER_UNAVAILABLE)`, so a PUT is refused and an event held, never run under
///   another binding's settings (SEAM-16 INV-EXT-18, INV-EXT-29).
/// - Any other plan: the one `Draining` binding of this release subscribed to `hook`, if there is exactly one, so that
///   a recorded `object.committed` job of a binding disabled with drain still runs under its own settings (SEAM-16:
///   only drain runs recorded work). A binding disabled with cancel, suspended or revoked is never named, so its jobs
///   never run: `None` (the feed then cancels or holds such a job).
fn bound_from(hook: u32, bindings: &[PluginBinding], serves: Serves) -> (Plan, Option<Bound>) {
    let plan = fold(hook, bindings, serves);
    let of_release = |b: &&PluginBinding| {
        b.subscription(hook).is_some() && b.release().is_ok_and(|r| serves.serves(r))
    };
    let bound_of = Bound::of;
    fn one<'a>(mut it: impl Iterator<Item = &'a PluginBinding>) -> Option<&'a PluginBinding> {
        match (it.next(), it.next()) {
            (Some(b), None) => Some(b),
            _ => None,
        }
    }
    if plan == Plan::Run {
        let runs = bindings.iter().filter(|b| {
            of_release(b)
                && matches!(
                    (b.desired(), b.effective()),
                    (Ok(DesiredState::Enabled), Ok(EffectiveState::Active))
                )
        });
        match one(runs).and_then(bound_of) {
            Some(b) => (Plan::Run, Some(b)),
            None => (Plan::Refuse(ext::EXT_PROVIDER_UNAVAILABLE), None),
        }
    } else {
        (
            plan,
            one(bindings
                .iter()
                .filter(of_release)
                .filter(|b| matches!(b.effective(), Ok(EffectiveState::Draining))))
            .and_then(bound_of),
        )
    }
}

async fn plan_in<T: GuardedTxn>(
    t: &mut T,
    bucket: BucketId,
    serves: Serves,
    hook: u32,
) -> Result<(Plan, Option<Bound>), MdError> {
    Ok(plans_of(&read_bindings(t, bucket).await?, serves, hook))
}

/// The `hook` plan of one read of a bucket's bindings ([`read_bindings`]).
fn plans_of(
    read: &Option<(Vec<PluginBinding>, bool, u64)>,
    serves: Serves,
    hook: u32,
) -> (Plan, Option<Bound>) {
    match read {
        None => (Plan::NoRecords, None),
        // more bindings than one page: the plan is never guessed from part of them
        Some((_, true, _)) => (Plan::Refuse(ext::EXT_PROVIDER_UNAVAILABLE), None),
        Some((bindings, false, set_generation)) => {
            let (plan, bound) = bound_from(hook, bindings, serves);
            // S3.3: the binding carries the generation of the head row read with it, never a constant
            let bound = bound.map(|b| Bound {
                set_generation: *set_generation,
                ..b
            });
            (plan, bound)
        }
    }
}

/// The bucket's bindings, whether the page was full, and the binding-set generation of its head row (read in the same
/// transaction); `None` when it has no head row.
async fn read_bindings<T: GuardedTxn>(
    t: &mut T,
    bucket: BucketId,
) -> Result<Option<(Vec<PluginBinding>, bool, u64)>, MdError> {
    let head = PluginBindingKey::head(bucket);
    let Some(set) = t.get::<BindingSetHead>(&head).await? else {
        // SEAM-03 INV-MD-38: R23, a missing head row is generation 0, and a binding found without one is malformed,
        // never read as unbound (SEAM-16 INV-EXT-18)
        let stray = t
            .scan(&ScopedRange::<PluginBinding>::lead(&bucket), 1)
            .await?;
        if !stray.is_empty() {
            return Err(NvStxError::builder(nv_stx_errors::md::MD_VALUE_MALFORMED).build());
        }
        return Ok(None);
    };
    let rows = t
        .scan(
            &ScopedRange::<PluginBinding>::lead(&bucket).after(head),
            MAX_SCAN_READ,
        )
        .await?;
    let full = rows.len() >= usize::try_from(MAX_SCAN_READ).unwrap_or(usize::MAX);
    let bindings = rows.into_iter().map(|(_, v)| v.record).collect();
    Ok(Some((bindings, full, set.record.binding_set_generation)))
}

/// (S3.9 slice 5) Whether a `job.requested` job of the bucket whose bindings are `page` (`None`: no head row; `(rows,
/// full)` otherwise) would run under one of this process's bindings (`package`): the feed's own plan for hook
/// [`JOB_REQUESTED`] is `Run` with its binding named. Any other plan (no records, none subscribed, a full page, a
/// disabled or foreign-release binding) is no.
pub(crate) fn requested_runs(
    page: Option<&(Vec<PluginBinding>, bool)>,
    package: Option<[u8; 32]>,
) -> bool {
    match page {
        Some((bindings, false)) => matches!(
            bound_from(JOB_REQUESTED, bindings, Serves::One(package)),
            (Plan::Run, Some(_))
        ),
        _ => false,
    }
}

/// The plan of one page of a bucket's bindings (module doc).
pub(crate) fn plan_from(bindings: &[PluginBinding], package: Option<[u8; 32]>) -> Plan {
    fold(PUT_ADMIT, bindings, Serves::One(package))
}

/// The plan of one page of a bucket's bindings for `hook` (module doc).
fn fold(hook: u32, bindings: &[PluginBinding], serves: Serves) -> Plan {
    let mut plan = Plan::Empty;
    for b in bindings {
        let Some(sub) = b.subscription(hook) else {
            continue;
        };
        // every stored binding passed R22 on read, so these never fail; a failure refuses rather than skips
        let (Ok(desired), Ok(effective), Ok(release)) = (b.desired(), b.effective(), b.release())
        else {
            return Plan::Refuse(ext::EXT_PROVIDER_UNAVAILABLE);
        };
        let this = match (desired, effective) {
            // SEAM-16 INV-EXT-39: the binding pins a release this process does not serve: never a pass
            (DesiredState::Enabled, EffectiveState::Active) if serves.serves(release) => Plan::Run,
            (DesiredState::Enabled, EffectiveState::Active) => {
                Plan::Refuse(ext::EXT_PROVIDER_MISSING)
            }
            // SEAM-16 INV-EXT-18: a required gate that cannot run now refuses, never fails open
            (DesiredState::Enabled, _) if sub.required => {
                Plan::Refuse(ext::EXT_PROVIDER_UNAVAILABLE)
            }
            _ => Plan::Empty,
        };
        plan = match (plan, this) {
            (Plan::Refuse(c), _) | (_, Plan::Refuse(c)) => return Plan::Refuse(c),
            (Plan::Run, _) | (_, Plan::Run) => Plan::Run,
            _ => Plan::Empty,
        };
    }
    plan
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

    use super::*;
    use crate::exec::audit_sealer::run_tests::{Mem, block_on, ctx, scope};
    use nv_stx_metadata::authority::{Record, RecordKey};
    use nv_stx_metadata::records::plugin_binding::{
        DisableMode, HookMode, StateReason, Subscription,
    };
    use nv_stx_types::id::BindingId;

    const DEV: [u8; 32] = [0xD1; 32];
    const OTHER: [u8; 32] = [0x07; 32];

    fn bucket() -> BucketId {
        BucketId::from_bytes([0x33; 16]).unwrap()
    }

    /// A binding of `bucket()` pinned to `release`, with a `put.admit` gate (`required`) and nothing else.
    fn gate(n: u8, release: [u8; 32], required: bool) -> PluginBinding {
        PluginBinding {
            binding_id: vec![n; 16],
            generation: 1,
            bucket_id: bucket().as_bytes().to_vec(),
            installation_id: vec![0x55; 16],
            installation_generation: 1,
            release_digest: release.to_vec(),
            schema_digest: vec![0xCD; 32],
            desired_state: DesiredState::Enabled as i32,
            disable_mode: 0,
            effective_state: EffectiveState::Active as i32,
            reason: 0,
            subscriptions: vec![Subscription {
                hook: PUT_ADMIT,
                mode: HookMode::Sync as i32,
                required,
                deadline_ms: 2_000,
            }],
            order: 1,
            output: None,
            created_by: None,
            settings: None,
        }
    }

    /// `b` in desired state `d` (disable mode `m`), effective state `e` (reason `r`).
    fn state(
        b: PluginBinding,
        (d, m): (DesiredState, i32),
        (e, r): (EffectiveState, i32),
    ) -> PluginBinding {
        PluginBinding {
            desired_state: d as i32,
            disable_mode: m,
            effective_state: e as i32,
            reason: r,
            ..b
        }
    }

    /// An observer of `object.committed` only.
    fn observer(n: u8) -> PluginBinding {
        PluginBinding {
            subscriptions: vec![Subscription {
                hook: 8,
                mode: HookMode::Async as i32,
                required: false,
                deadline_ms: 0,
            }],
            ..gate(n, OTHER, false)
        }
    }

    #[test]
    fn an_active_gate_on_this_release_runs_and_on_another_release_refuses() {
        // ALLOW: the binding pins the release this process serves
        assert_eq!(plan_from(&[gate(1, DEV, true)], Some(DEV)), Plan::Run);
        // DENY: another release, or no provider at all (the zero-plugin host), is never a pass
        assert_eq!(
            plan_from(&[gate(1, OTHER, true)], Some(DEV)),
            Plan::Refuse(ext::EXT_PROVIDER_MISSING)
        );
        assert_eq!(
            plan_from(&[gate(1, DEV, false)], None),
            Plan::Refuse(ext::EXT_PROVIDER_MISSING)
        );
        // and a refusal wins over a run, whatever the order
        assert_eq!(
            plan_from(&[gate(1, DEV, true), gate(2, OTHER, true)], Some(DEV)),
            Plan::Refuse(ext::EXT_PROVIDER_MISSING)
        );
        assert_eq!(
            plan_from(&[gate(2, OTHER, true), gate(1, DEV, true)], Some(DEV)),
            Plan::Refuse(ext::EXT_PROVIDER_MISSING)
        );
    }

    #[test]
    fn a_required_gate_that_cannot_run_refuses_and_a_disabled_or_unsubscribed_binding_is_skipped() {
        let enabled = (DesiredState::Enabled, 0);
        let pending = (EffectiveState::Pending, 0);
        let suspended = (EffectiveState::Suspended, StateReason::ParentRevoked as i32);
        // DENY: an enabled required gate that is not active yet, or suspended
        for e in [
            state(gate(1, DEV, true), enabled, pending),
            state(gate(1, DEV, true), enabled, suspended),
        ] {
            assert_eq!(
                plan_from(&[e], Some(DEV)),
                Plan::Refuse(ext::EXT_PROVIDER_UNAVAILABLE)
            );
        }
        // ALLOW (the empty plan): an optional gate that cannot run, a disabled binding, an observer only
        let disabled = (DesiredState::Disabled, DisableMode::Drain as i32);
        let (draining, off) = ((EffectiveState::Draining, 0), (EffectiveState::Disabled, 0));
        for b in [
            state(gate(1, DEV, false), enabled, pending),
            state(gate(1, DEV, true), disabled, draining),
            state(gate(1, OTHER, true), disabled, off),
            observer(3),
        ] {
            assert_eq!(plan_from(&[b], Some(DEV)), Plan::Empty);
        }
        assert_eq!(plan_from(&[], Some(DEV)), Plan::Empty);
    }

    /// Stores `v` at `k` as committed revision 1 (the double's commit needs a publication marker).
    fn store<R: Record>(mem: &Mem, s: &MetadataScope, k: &R::Key, v: &R) {
        let mut body = Vec::new();
        v.encode_body(&mut body).unwrap();
        let mut rows = mem.rows.lock().unwrap();
        rows.insert(k.encode(s).unwrap(), (1, body));
    }

    #[test]
    fn the_plan_is_read_from_the_stored_head_row_and_bindings() {
        let (mem, c) = (Mem::default(), ctx());
        let s = scope(&c);
        let plan = |b: BucketId, p| block_on(put_admit_plan(&mem, &s, b, Some(p))).unwrap().0;
        // no head row: the list decides, whatever else the store holds
        assert_eq!(plan(bucket(), DEV), Plan::NoRecords);
        // a head row with no binding after it: records exist, the empty plan
        let head = BindingSetHead {
            binding_set_generation: 1,
        };
        store(&mem, &s, &PluginBindingKey::head(bucket()), &head);
        assert_eq!(plan(bucket(), DEV), Plan::Empty);
        // ALLOW: an active gate pinned to this release
        let b = gate(1, DEV, true);
        let id = BindingId::from_bytes([1; 16]).unwrap();
        let k = PluginBindingKey::binding(bucket(), id, 1).unwrap();
        store(&mem, &s, &k, &b);
        assert_eq!(plan(bucket(), DEV), Plan::Run);
        // DENY: the same record read by a process serving another release
        assert_eq!(
            plan(bucket(), OTHER),
            Plan::Refuse(ext::EXT_PROVIDER_MISSING)
        );
        // another bucket's records are not this bucket's
        let other = BucketId::from_bytes([0x44; 16]).unwrap();
        assert_eq!(plan(other, OTHER), Plan::NoRecords);
    }

    #[test]
    fn a_binding_without_its_head_row_is_malformed_never_no_records() {
        let (mem, c) = (Mem::default(), ctx());
        let s = scope(&c);
        // DENY (R23): an active required gate stored with no head row is refused, never read as unbound
        let id = BindingId::from_bytes([1; 16]).unwrap();
        let k = PluginBindingKey::binding(bucket(), id, 1).unwrap();
        store(&mem, &s, &k, &gate(1, DEV, true));
        let e = block_on(put_admit_plan(&mem, &s, bucket(), Some(DEV))).unwrap_err();
        assert_eq!(e.code(), nv_stx_errors::md::MD_VALUE_MALFORMED);
        // ALLOW: the same binding with its head row
        let head = BindingSetHead {
            binding_set_generation: 1,
        };
        store(&mem, &s, &PluginBindingKey::head(bucket()), &head);
        let p = block_on(put_admit_plan(&mem, &s, bucket(), Some(DEV)))
            .unwrap()
            .0;
        assert_eq!(p, Plan::Run);
    }

    /// S4.23 slice 1b: an `object.committed` Run carries the one binding it runs under, with its stored settings, so
    /// the worker is launched with them. A second active binding of the same release on the bucket holds the event
    /// (never delivered under the other binding's settings); a binding of another release is not this worker's.
    #[test]
    fn s423_a_committed_run_carries_its_bindings_settings() {
        let bound = |n: u8, settings: Option<&[u8]>| PluginBinding {
            release_digest: DEV.to_vec(),
            generation: 3,
            settings: settings.map(<[u8]>::to_vec),
            ..observer(n)
        };
        let (plan, b) = bound_from(
            OBJECT_COMMITTED,
            &[bound(1, Some(br#"{"key_prefix":"in/"}"#))],
            Serves::One(Some(DEV)),
        );
        assert_eq!(plan, Plan::Run);
        assert_eq!(
            b,
            Some(Bound {
                binding: [1; 16],
                generation: 3,
                release: DEV,
                settings: Some(br#"{"key_prefix":"in/"}"#.to_vec()),
                output: None,
                set_generation: 0,
                namespace: None,
                tenant: None,
                bucket: None,
            })
        );
        // a configless binding: no settings (the worker gets `{}`)
        let (_, b) = bound_from(OBJECT_COMMITTED, &[bound(1, None)], Serves::One(Some(DEV)));
        assert_eq!(b.map(|b| b.settings), Some(None));
        // two bindings of this release: held
        assert_eq!(
            bound_from(
                OBJECT_COMMITTED,
                &[bound(1, None), bound(2, Some(b"{}"))],
                Serves::One(Some(DEV))
            ),
            (Plan::Refuse(ext::EXT_PROVIDER_UNAVAILABLE), None)
        );
        // nothing observes: no binding
        assert_eq!(
            bound_from(
                OBJECT_COMMITTED,
                &[gate(1, DEV, false)],
                Serves::One(Some(DEV))
            ),
            (Plan::Empty, None)
        );
    }

    /// S4.23 slice 1c: a `put.admit` Run carries its one binding and settings (the gate's worker is launched with them),
    /// and two active gates of the release refuse the PUT. A binding no longer active (draining) still names itself, so
    /// a recorded `object.committed` job runs under its own settings; a binding of another release names none.
    #[test]
    fn s423_a_put_admit_run_carries_its_binding_and_a_draining_observer_names_its_own() {
        let g = |n: u8, settings: Option<&[u8]>| PluginBinding {
            settings: settings.map(<[u8]>::to_vec),
            ..gate(n, DEV, true)
        };
        let (plan, b) = bound_from(
            PUT_ADMIT,
            &[g(1, Some(br#"{"mode":"enforce"}"#))],
            Serves::One(Some(DEV)),
        );
        assert_eq!(plan, Plan::Run);
        assert_eq!(
            b.map(|b| (b.binding, b.settings)),
            Some(([1; 16], Some(br#"{"mode":"enforce"}"#.to_vec())))
        );
        assert_eq!(
            bound_from(PUT_ADMIT, &[g(1, None), g(2, None)], Serves::One(Some(DEV))),
            (Plan::Refuse(ext::EXT_PROVIDER_UNAVAILABLE), None)
        );
        let draining = PluginBinding {
            release_digest: DEV.to_vec(),
            desired_state: DesiredState::Disabled as i32,
            disable_mode: DisableMode::Drain as i32,
            effective_state: EffectiveState::Draining as i32,
            settings: Some(br#"{"key_prefix":"in/"}"#.to_vec()),
            ..observer(1)
        };
        let (plan, b) = bound_from(
            OBJECT_COMMITTED,
            std::slice::from_ref(&draining),
            Serves::One(Some(DEV)),
        );
        assert_eq!(plan, Plan::Empty);
        assert_eq!(
            b.and_then(|b| b.settings),
            Some(br#"{"key_prefix":"in/"}"#.to_vec())
        );
        assert_eq!(
            bound_from(
                OBJECT_COMMITTED,
                std::slice::from_ref(&draining),
                Serves::One(Some(OTHER))
            )
            .1,
            None
        );
        // DENY (XO, promoted M1): a binding disabled with cancel, suspended or revoked names nothing, so a recorded job
        // never runs under it
        for (d, m, e) in [
            (
                DesiredState::Disabled,
                DisableMode::Cancel,
                EffectiveState::Cancelling,
            ),
            (
                DesiredState::Disabled,
                DisableMode::Cancel,
                EffectiveState::Disabled,
            ),
            (
                DesiredState::Enabled,
                DisableMode::Unspecified,
                EffectiveState::Suspended,
            ),
        ] {
            let b = PluginBinding {
                desired_state: d as i32,
                disable_mode: m as i32,
                effective_state: e as i32,
                ..draining.clone()
            };
            assert_eq!(
                bound_from(OBJECT_COMMITTED, &[b], Serves::One(Some(DEV))).1,
                None,
                "{e:?}"
            );
        }
    }

    /// (S3.9 slice 5) The job request's 403 rule. ALLOW: one active binding of this release subscribed to
    /// `job.requested`. DENY: no head row, no binding, a full page, only `put.admit` or `object.committed`
    /// subscribers, another release, a disabled binding, no release served here.
    #[test]
    fn s39_5_a_job_runs_only_under_an_active_job_requested_binding_of_this_release() {
        let requested = |n: u8, release: [u8; 32]| PluginBinding {
            subscriptions: vec![Subscription {
                hook: JOB_REQUESTED,
                mode: HookMode::Async as i32,
                required: false,
                deadline_ms: 0,
            }],
            ..gate(n, release, false)
        };
        let page = |b: Vec<PluginBinding>, full: bool| Some((b, full));
        assert!(requested_runs(
            page(vec![requested(1, DEV)], false).as_ref(),
            Some(DEV)
        ));
        for (p, package, why) in [
            (None, Some(DEV), "no head row"),
            (page(vec![], false), Some(DEV), "no binding"),
            (
                page(vec![requested(1, DEV)], true),
                Some(DEV),
                "a full page",
            ),
            (
                page(vec![gate(1, DEV, false), observer(2)], false),
                Some(DEV),
                "no job.requested subscriber",
            ),
            (
                page(vec![requested(1, OTHER)], false),
                Some(DEV),
                "another release",
            ),
            (
                page(vec![requested(1, DEV)], false),
                None,
                "no release here",
            ),
            (
                page(
                    vec![state(
                        requested(1, DEV),
                        (DesiredState::Disabled, DisableMode::Cancel as i32),
                        (EffectiveState::Disabled, 0),
                    )],
                    false,
                ),
                Some(DEV),
                "a disabled binding",
            ),
        ] {
            assert!(!requested_runs(p.as_ref(), package), "{why}");
        }
    }
}
