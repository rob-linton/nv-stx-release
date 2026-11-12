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
const PUT_ADMIT: u32 = 1;
/// The `object.committed` hook code (SEAM-16 hook catalogue).
const OBJECT_COMMITTED: u32 = 8;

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

/// The plan for a PUT into `bucket`, read from `md` under `scope` (module doc). `package` is the release digest this
/// process's gate provider pins (`None` with no provider: the zero-plugin host).
///
/// # Errors
/// The read's own failure; the caller refuses the PUT with its code.
pub(crate) async fn put_admit_plan<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    bucket: BucketId,
    package: Option<[u8; 32]>,
) -> Result<Plan, MdError> {
    let mut t = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let read = plan_in(&mut t, bucket, package, PUT_ADMIT).await;
    let _ = t.rollback().await;
    read
}

/// Part 2: what `bucket`'s records say about delivering one `object.committed` event (module doc), read in the
/// caller's transaction `t`: `Run` delivers it through this process's provider (`package`), `Empty` consumes it
/// undelivered, `Refuse` holds it.
///
/// # Errors
/// The read's own failure; the caller holds the event.
pub(crate) async fn committed_plan_in<T: GuardedTxn>(
    t: &mut T,
    bucket: BucketId,
    package: Option<[u8; 32]>,
) -> Result<Plan, MdError> {
    plan_in(t, bucket, package, OBJECT_COMMITTED).await
}

async fn plan_in<T: GuardedTxn>(
    t: &mut T,
    bucket: BucketId,
    package: Option<[u8; 32]>,
    hook: u32,
) -> Result<Plan, MdError> {
    Ok(match read_bindings(t, bucket).await? {
        None => Plan::NoRecords,
        // more bindings than one page: the plan is never guessed from part of them
        Some((_, true)) => Plan::Refuse(ext::EXT_PROVIDER_UNAVAILABLE),
        Some((bindings, false)) => fold(hook, &bindings, package),
    })
}

/// The bucket's bindings, and whether the page was full; `None` when it has no head row.
async fn read_bindings<T: GuardedTxn>(
    t: &mut T,
    bucket: BucketId,
) -> Result<Option<(Vec<PluginBinding>, bool)>, MdError> {
    let head = PluginBindingKey::head(bucket);
    if t.get::<BindingSetHead>(&head).await?.is_none() {
        // SEAM-03 INV-MD-38: R23, a missing head row is generation 0, and a binding found without one is malformed,
        // never read as unbound (SEAM-16 INV-EXT-18)
        let stray = t
            .scan(&ScopedRange::<PluginBinding>::lead(&bucket), 1)
            .await?;
        if !stray.is_empty() {
            return Err(NvStxError::builder(nv_stx_errors::md::MD_VALUE_MALFORMED).build());
        }
        return Ok(None);
    }
    let rows = t
        .scan(
            &ScopedRange::<PluginBinding>::lead(&bucket).after(head),
            MAX_SCAN_READ,
        )
        .await?;
    let full = rows.len() >= usize::try_from(MAX_SCAN_READ).unwrap_or(usize::MAX);
    let bindings = rows.into_iter().map(|(_, v)| v.record).collect();
    Ok(Some((bindings, full)))
}

/// The plan of one page of a bucket's bindings (module doc).
pub(crate) fn plan_from(bindings: &[PluginBinding], package: Option<[u8; 32]>) -> Plan {
    fold(PUT_ADMIT, bindings, package)
}

/// The plan of one page of a bucket's bindings for `hook` (module doc).
fn fold(hook: u32, bindings: &[PluginBinding], package: Option<[u8; 32]>) -> Plan {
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
            (DesiredState::Enabled, EffectiveState::Active) if package == Some(release) => {
                Plan::Run
            }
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
        let plan = |b: BucketId, p| block_on(put_admit_plan(&mem, &s, b, Some(p))).unwrap();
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
        let p = block_on(put_admit_plan(&mem, &s, bucket(), Some(DEV))).unwrap();
        assert_eq!(p, Plan::Run);
    }
}
