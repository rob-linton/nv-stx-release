//! S4.12 slice 1: one PUT's EC plan over the node's pools (`ec_layout`, [`crate::ec`]), and the record sizing that cuts a
//! one-stripe body into exactly `k` records. Anything the slice does not cover is written plain, logged at debug.

use std::sync::Arc;

use nv_stx_encoded_store::store::StoreScope;
use nv_stx_object_io::pipeline::drive_io::{DriveId, DynDriveIo};
use nv_stx_object_io::pipeline::ec::{EcPlain, EcPlan, ec_limits};
use nv_stx_object_io::pipeline::engine::EngineLimits;

use super::{Admitted, AdmittedTarget};

/// The EC plan of one PUT: members `i` on the write scopes' pools `(h + i) mod N`, the same node-wide rotation as the
/// PUT's home pool; `None` (written plain) with fewer write pools than `k + m` or no placement generation.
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
            "io.put: written plain under the EC layout (fewer pools take this namespace's writes than k + m)"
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

/// The plan and the engine limits a PUT is accepted with: a whole-object PUT of one stripe keeps its plan and takes
/// records of `ceil(len / k)` bytes; a part or a body this slice does not cover drops the plan (logged at debug) and
/// keeps `limits`. The bench start (one-sync, on by default) does not drop it: a coded PUT is never held (it has k > 1
/// records, or `set_ec` refuses a held session) and is never answered early (`PutExec::early_eligible`), so it always
/// takes the synchronous publication, which carries its stripe rows.
pub(crate) fn limits<'a>(
    ec: Option<EcPlan<'a>>,
    admitted: &Admitted,
    limits: EngineLimits,
) -> (Option<EcPlan<'a>>, EngineLimits) {
    let Some(plan) = ec else {
        return (None, limits);
    };
    let len = match &admitted.target {
        AdmittedTarget::Put { declared_len, .. } => *declared_len,
        _ => {
            tracing::debug!(ec.plain = ?EcPlain::NotWholeObject, "io.put: written plain under the EC layout");
            return (None, limits);
        }
    };
    match ec_limits(len, plan.k, &limits) {
        Ok(l) => (Some(plan), l),
        Err(reason) => {
            tracing::debug!(ec.plain = ?reason, "io.put: written plain under the EC layout");
            (None, limits)
        }
    }
}
