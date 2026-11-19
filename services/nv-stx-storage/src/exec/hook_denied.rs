//! S3.7 task 4b (WP-D2-07; nv-stx3's SEAM-18 ruling of 18 November 2026: `ext.hook.denied` via S1 + emission fold): a
//! metadata gate's refusal of a PUT (`put.admit`, or `object.pre-publish` of a PutObject or a Complete) is handed to
//! the S1 writer, which folds it per (namespace, bucket, hook, code) per 60 s window into one record.
//!
//! - **Never changes the refusal.** The hand-over returns nothing: the caller answers with the refusal it already
//!   holds, so an unavailable or read-only spool, a full queue or a record the writer cannot admit never turns a
//!   refusal into an admit (fail closed; the writer counts and logs each, `audit_s1::start`).
//! - **Off the answer path.** One non-blocking enqueue (`S1Audit::hook_denied`): the answer never waits on the spool.
//! - **IDs and code names only** (SEAM-18 condition 1): the request's tenant, namespace, bucket and `RequestId`, the
//!   hook's catalogue name and the SEAM-20 code name; nothing of the key, its metadata or the payload.

use nv_stx_errors::ErrorCode;
use nv_stx_kernel::resources::audit::writer::{HookDenial, S1Audit};
use nv_stx_types::context::RequestContext;

/// The `put.admit` hook's catalogue name.
pub(crate) const PUT_ADMIT: &str = "put.admit";
/// The `put.inspect` hook's catalogue name (S3.8).
pub(crate) const PUT_INSPECT: &str = "put.inspect";
/// The `object.pre-publish` hook's catalogue name.
pub(crate) const PRE_PUBLISH: &str = "object.pre-publish";

/// Where a hook refusal goes: the S1 writer in the product, a recorder in tests.
pub(crate) trait DenialSink: Send + Sync {
    /// Hands one refusal over; never blocks and returns nothing the refusal could depend on.
    fn hook_denied(&self, d: HookDenial);
}

impl DenialSink for S1Audit {
    fn hook_denied(&self, d: HookDenial) {
        Self::hook_denied(self, d);
    }
}

/// Hands the refusal of `hook` with `code` under `ctx` to `sink` (none: the S1 writer did not start, which
/// `audit_s1::start` logged once). A context with no bucket or a code with no registered name is logged and not
/// recorded; the refusal stands either way.
pub(crate) fn record(
    sink: Option<&dyn DenialSink>,
    ctx: &RequestContext,
    hook: &'static str,
    code: ErrorCode,
) {
    let Some(sink) = sink else { return };
    let (Some(b), Some(name)) = (ctx.bucket(), code.name()) else {
        tracing::warn!(
            hook,
            "audit S1: a hook refusal without a bucket or a registered code is not recorded"
        );
        return;
    };
    let scope = ctx.scope();
    sink.hook_denied(HookDenial {
        tenant: *scope.tenant.as_bytes(),
        namespace: *scope.namespace.as_bytes(),
        bucket: *b.bucket.as_bytes(),
        hook,
        code: name,
        request_id: *ctx.request_id().as_bytes(),
    });
}

/// A recorder of hook refusals, for tests.
#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct Recorded(pub(crate) std::sync::Mutex<Vec<HookDenial>>);

#[cfg(test)]
impl DenialSink for Recorded {
    fn hook_denied(&self, d: HookDenial) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(d);
    }
}
