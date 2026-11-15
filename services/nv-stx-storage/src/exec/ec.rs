//! S4.12 slice 1: one PUT's EC plan over the node's pools (`ec_layout`, [`crate::ec`]), and the record sizing that cuts a
//! body of `n` stripes into exactly `n × k` records (S4.12b A1, `ec_limits`' even cut; A2: over one page too, published
//! in chunks).
//!
//! Rob q125 (14 November 2026): under an EC layout no body is acknowledged as one copy. A body the layout does not code
//! (more records than its publication holds, a multipart part over one stripe or of at most the inline size, a sealed
//! session of a namespace below StorageFormatVersion 2 or over one page (S4.12b C1), one that cuts into fewer than `k`
//! records, an inline-sized body PD does not keep `m + 1` replicas of, or a node where fewer than `k + m` pools take the
//! namespace's writes) is written as `m + 1` full copies on `m + 1` distinct pools ([`EcWiring::copies`]); with fewer
//! than `m + 1` such pools it is refused `IO_ADMISSION_REJECTED` (S3 `503 SlowDown`) before any byte, never written
//! with fewer copies. An empty body writes no record, and an inline body PD keeps `m + 1` replicas of stays inline.
//! S4.12 B1: an UploadPart of one stripe is coded as a whole PUT is.

use std::sync::Arc;

use nv_stx_encoded_store::store::StoreScope;
use nv_stx_object_io::pipeline::drive_io::{DriveId, DynDriveIo};
use nv_stx_object_io::pipeline::ec::{CopyPlan, EcPlain, EcPlan, ec_limits};
use nv_stx_object_io::pipeline::engine::EngineLimits;

use super::{Admitted, AdmittedTarget};

/// The EC plan of one PUT: members `i` on the write scopes' pools `(h + i) mod N`, the same node-wide rotation as the
/// PUT's home pool; `None` (not coded: written as `m + 1` copies, [`wiring`]) with fewer write pools than `k + m` or
/// no placement generation.
pub(crate) fn plan<'a>(
    setup: &crate::ec::EcSetup,
    drives: &'a dyn DynDriveIo,
    scopes: &[(DriveId, StoreScope)],
    h: usize,
    placement_generation: u64,
) -> Option<EcPlan<'a>> {
    let (k, m) = (setup.layout.k, setup.layout.m);
    let need = usize::from(k).saturating_add(usize::from(m));
    let n = scopes.len();
    if n < need || placement_generation == 0 {
        tracing::debug!(
            pools = n,
            need,
            placement_generation,
            "io.put: not erasure-coded under the EC layout (fewer pools take this namespace's writes than k + m, or no \
             placement generation)"
        );
        return None;
    }
    let pools = (0..need)
        .map(|i| scopes.get(h.checked_add(i)? % n).cloned())
        .collect::<Option<Vec<_>>>()?;
    Some(EcPlan {
        k,
        m,
        coder: Arc::clone(&setup.coder),
        drives,
        pools,
        topology_generation: placement_generation,
    })
}

/// Rob q125: the `m + 1` copy pools of one PUT, the home pool `h` first and then the next pools of the same rotation
/// `(h + i) mod N`; `None` with fewer than `m + 1` write pools (the PUT is then refused if it writes any record).
pub(crate) fn copy_plan<'a>(
    m: u8,
    drives: &'a dyn DynDriveIo,
    scopes: &[(DriveId, StoreScope)],
    h: usize,
) -> Option<CopyPlan<'a>> {
    let need = usize::from(m).saturating_add(1);
    let n = scopes.len();
    if n < need || need < 2 {
        return None;
    }
    let pools = (0..need)
        .map(|i| scopes.get(h.checked_add(i)? % n).cloned())
        .collect::<Option<Vec<_>>>()?;
    Some(CopyPlan { drives, pools })
}

/// What the PUT arm hands `route_put` under an EC layout (`ec_layout` set): the stripe when it can be coded, the `m +
/// 1` copy pools otherwise, and PD's replica count reader for an inline-sized body.
pub(crate) struct EcWiring<'a> {
    /// The `k + m` stripe ([`plan`]); `None` when this node cannot code it.
    pub(crate) coded: Option<EcPlan<'a>>,
    /// The `m + 1` copy pools ([`copy_plan`]); `None` with fewer than `m + 1` write pools.
    pub(crate) copies: Option<CopyPlan<'a>>,
    /// The RECLAIM scope of each copy pool after the home (`copies.pools[1..]`, in order): a stream-lane PUT abandoned
    /// before its publication reclaims its stream's segments there as on its home pool.
    pub(crate) copy_reclaim: Vec<Option<StoreScope>>,
    /// The layout's `m`.
    pub(crate) m: u8,
    /// PD's `max-replicas` ([`crate::ec::PdReplicas`]), read only for an inline-sized body.
    pub(crate) replicas: Arc<dyn crate::ec::PdReplicas>,
    /// S4.12b C2b-2: the manifest-auth authenticator a sealed stripe's descriptor is tagged with; `None` refuses a
    /// sealed coded PUT at its finish (nothing published). (S4.12b C3) Borrowed from the host: a PUT clones it only
    /// when it is sealed and coded ([`super::route_put::descriptor_auth_for`]).
    pub(crate) auth: Option<&'a Arc<dyn nv_stx_object_io::pipeline::stripe_auth::DescriptorAuth>>,
}

/// The [`EcWiring`] of one PUT on `scopes` with home `h`: [`plan`], [`copy_plan`] and each copy pool's RECLAIM scope
/// from `reclaim`; (S4.12b C2b-2) `auth` the host's stripe-descriptor authenticator.
pub(crate) fn wiring<'a>(
    setup: &crate::ec::EcSetup,
    drives: &'a dyn DynDriveIo,
    scopes: &[(DriveId, StoreScope)],
    h: usize,
    placement_generation: u64,
    reclaim: impl Fn(&DriveId) -> Option<StoreScope>,
    auth: Option<&'a Arc<dyn nv_stx_object_io::pipeline::stripe_auth::DescriptorAuth>>,
) -> EcWiring<'a> {
    let copies = copy_plan(setup.layout.m, drives, scopes, h);
    let copy_reclaim = copies
        .as_ref()
        .map(|c| c.pools.iter().skip(1).map(|(p, _)| reclaim(p)).collect())
        .unwrap_or_default();
    EcWiring {
        coded: plan(setup, drives, scopes, h, placement_generation),
        copies,
        copy_reclaim,
        m: setup.layout.m,
        replicas: Arc::clone(&setup.replicas),
        auth,
    }
}

/// How a PUT under an EC layout that is not coded is protected (Rob q125).
pub(crate) enum Copies<'a> {
    /// `m + 1` copies on these pools; the copy pools' RECLAIM scopes after the home ([`EcWiring::copy_reclaim`]).
    Plan(CopyPlan<'a>, Vec<Option<StoreScope>>),
    /// Fewer than `m + 1` pools take the namespace's writes: a PUT that writes any record is refused.
    TooFewPools,
}

/// The EC layout's choice for one PUT: the stripe it is coded as, when it can be; and how it is copied otherwise.
pub(crate) struct EcChoice<'a> {
    /// Tried first (`PutExec::set_ec`); `None` when this PUT is not coded.
    pub(crate) coded: Option<EcPlan<'a>>,
    /// `None` without an EC layout; with one, the copies a PUT not coded takes (`PutExec::set_copies`).
    pub(crate) copies: Option<Copies<'a>>,
}

/// The choice and the engine limits a PUT is accepted with. A whole-object PUT of `n` stripes keeps its plan and takes
/// records of `ceil(len / (n × k))` bytes (S4.12b A1; A2: over one page too); (S4.12 B1) an UploadPart of one stripe
/// keeps its plan and takes records of `ceil(len / k)` bytes. Every other PUT under the layout keeps `limits` and is
/// copied (Rob q125): any other target (`NotWholeObject`), a body of more records than its publication holds
/// (`MultiStripe`) or a part over one stripe (`MultiStripe`, B2), one that cuts into fewer than `k` records or a part of
/// at most the inline size (`TooSmall`), or a node without the stripe's pools. An inline-sized body stays inline only
/// when PD keeps at least `m + 1` replicas ([`crate::ec::PdReplicas`], read here); otherwise it is accepted with
/// `inline_max = 0` and copied. The bench start's one-sync hold is not taken under the layout (`route_put`), so a coded
/// or copied PUT is never held.
pub(crate) fn limits<'a>(
    ec: Option<EcWiring<'a>>,
    admitted: &Admitted,
    limits: EngineLimits,
) -> (EcChoice<'a>, EngineLimits) {
    let Some(w) = ec else {
        return (
            EcChoice {
                coded: None,
                copies: None,
            },
            limits,
        );
    };
    let copies = Some(match w.copies {
        Some(p) => Copies::Plan(p, w.copy_reclaim),
        None => Copies::TooFewPools,
    });
    let not_coded = |copies, limits, reason: EcPlain| {
        tracing::debug!(ec.copies = ?reason, "io.put: not erasure-coded under the EC layout; written as m + 1 copies");
        (
            EcChoice {
                coded: None,
                copies,
            },
            limits,
        )
    };
    // S4.12 B1 (plan row (b)): an UploadPart of at most one stripe is coded as a whole PUT is, its stripe rows committed
    // with its part (`multipart::commit_part`); a larger part is still copied (`MultiStripe`, B2)
    let (len, part) = match &admitted.target {
        AdmittedTarget::Put { declared_len, .. } => (*declared_len, false),
        AdmittedTarget::Part { declared_len, .. } => (*declared_len, true),
        _ => return not_coded(copies, limits, EcPlain::NotWholeObject),
    };
    // an empty body writes no record (`PutExec::set_copies` leaves it as it is)
    if len == 0 {
        return (
            EcChoice {
                coded: None,
                copies,
            },
            limits,
        );
    }
    // a part is never inline (`PutExec::accept_with`): one at most the inline size is a tiny part, copied as the plan's
    // `TooSmall` (S4.12 plan (b)), its record size unchanged
    if part && len <= limits.inline_max {
        return not_coded(copies, limits, EcPlain::TooSmall);
    }
    if len <= limits.inline_max {
        let need = u64::from(w.m).saturating_add(1);
        let replicas = w.replicas.max_replicas();
        if replicas.is_some_and(|r| r >= need) {
            // XO ruling of 14 November 2026: TiKV keeps m + 1 replicas of the version row the body is inline in
            return (
                EcChoice {
                    coded: None,
                    copies,
                },
                limits,
            );
        }
        tracing::debug!(
            pd.max_replicas = ?replicas,
            need,
            "io.put: an inline-sized body under the EC layout is not inlined (PD keeps fewer than m + 1 replicas, \
             or its count is unknown); written as m + 1 copies"
        );
        return not_coded(
            copies,
            EngineLimits {
                inline_max: 0,
                ..limits
            },
            EcPlain::Inline,
        );
    }
    let Some(plan) = w.coded else {
        return not_coded(copies, limits, EcPlain::Pools);
    };
    match ec_limits(len, plan.k, &limits) {
        // S4.12 B1: a part of more than one stripe is still copied (B2 codes it)
        Ok(l) if part && len.div_ceil(l.record_size) > u64::from(plan.k) => {
            not_coded(copies, limits, EcPlain::MultiStripe)
        }
        Ok(l) => (
            EcChoice {
                coded: Some(plan),
                copies,
            },
            l,
        ),
        Err(reason) => not_coded(copies, limits, reason),
    }
}
