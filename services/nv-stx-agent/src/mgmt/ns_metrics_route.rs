//! S4.22 task 2 slices 2-3: `GET /v1/namespaces/{namespace_id}/observability/metrics`, one namespace's metrics at
//! cluster authority (SEAM-18 §3.11 plane P3, scope `Namespace`; nv-stx3's SEAM-17 and SEAM-18 ruling, recorded in the
//! PR that adds the row).
//!
//! - **Listener.** A builtin row served at cluster authority only: the cluster listener `agent.mgmt.cluster` answers
//!   it (`session::cluster_route`), and `agent.mgmt` answers it 421 `MGT_AUTHORITY_MISMATCH` before any handler
//!   (SEAM-17 INV-MGT-03). No product handler is asked: the agent holds the series ([`super::ns_metrics`]).
//! - **Authorization first, as the racks snapshot.** [`super::racks_dispatch::authorize_namespace`], the one check of
//!   the racks rows: storage's `internal.auz.evaluate` for the row's action `mgmt:namespaces.observability.metrics.get`
//!   on [the principal's home tenant, the path's namespace], from the verified session and the matched path only. A
//!   namespace that is unknown, another tenant's or not granted to the caller is the concealed 404, byte for byte; a
//!   system principal is 403 `AUZ_DENIED`. Nothing of the store is read before the explicit ALLOW, so the store's state
//!   tells a refused caller nothing.
//! - **Answer, after the ALLOW.** Any query is 422 `MGT_FIELD_INVALID` (`query`), never ignored. Then the store's
//!   [`NsRead`] for the allowed namespace only:
//!   - `Shown(Rendered)`: 200, the exposition (`text/plain; version=0.0.4`), rendered under that namespace's scope only
//!     (SEAM-18 INV-TEL-09: a foreign sample refuses the whole render);
//!   - `Shown(NotRecorded)`: 200, the one line [`NOT_RECORDED`] in `text/plain; charset=utf-8`, never an exposition and
//!     never the recorder-wide counts (#2692 review M1, XO ruling);
//!   - `Absent`: the concealed 404: no series, never an empty 200 that reads as zero (SEAM-18 INV-TEL-15);
//!   - `NoSnapshot`, or no store on this host: 503 `ERR_DEPENDENCY_UNAVAILABLE` (nothing is known);
//!   - `RenderRefused`: 500 `ERR_INTERNAL`, never a partial body.
//!
//! Blocking: the evaluate and a store refresh do socket I/O; the caller runs [`run`] on a blocking thread.

use nv_stx_auth::cluster_session::VerifiedClusterSession;
use nv_stx_errors::{ErrorCode, err};
use nv_stx_types::id::RequestId;

use super::cluster_dispatch::{Refused, RouteInput};
use super::cluster_session::StorageScc;
use super::ns_metrics::{NOT_RECORDED, NamespaceMetricStore, NsExposition, NsRead};
use super::racks_dispatch::{NamespaceGrant, authorize_namespace};

/// The row's operation.
pub(crate) const OPERATION: &str = nv_stx_mgmt_api::metrics::NS_METRICS_OPERATION;

/// What the route answers with a 200.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NsAnswer {
    /// The namespace's exposition, `text/plain; version=0.0.4`.
    Exposition(String),
    /// [`NOT_RECORDED`], one line, `text/plain; charset=utf-8`.
    NotRecorded,
}

impl NsAnswer {
    /// The 200's media type and body.
    pub(crate) fn into_text(self) -> (&'static str, Vec<u8>) {
        match self {
            Self::Exposition(text) => (nv_stx_mgmt_api::metrics::CONTENT_TYPE, text.into_bytes()),
            Self::NotRecorded => (
                nv_stx_mgmt_api::metrics::NOT_RECORDED_CONTENT_TYPE,
                format!("{NOT_RECORDED}\n").into_bytes(),
            ),
        }
    }
}

/// Runs `input` for the verified `session` as request `request` (module docs); `reresolve` verifies the session again
/// after a `STALE` evaluate. Blocking.
///
/// # Errors
/// [`Refused`]: [`authorize_namespace`]'s refusals; `MGT_FIELD_INVALID` (`query`); `ERR_DEPENDENCY_UNAVAILABLE` (no
/// store, no snapshot); `ERR_CONCEALED_NOT_FOUND` (absent); `ERR_INTERNAL` (a render refused); `ERR_FEATURE_PLANNED`
/// (a row that is not this one).
pub(crate) fn run(
    storage: &dyn StorageScc,
    store: Option<&NamespaceMetricStore>,
    session: &VerifiedClusterSession,
    reresolve: impl FnOnce() -> Result<VerifiedClusterSession, ErrorCode>,
    input: &RouteInput<'_>,
    request: &RequestId,
) -> Result<NsAnswer, Refused> {
    // SEAM-17 INV-MGT-34: only this row is answered here; another is planned (501), never a no-op
    if input.row.operation.0 != OPERATION {
        return Err(Refused::Code(err::ERR_FEATURE_PLANNED));
    }
    // SEAM-14 INV-AUZ-15: the racks rows' check, unchanged: the target is the path's namespace under the caller's
    // home tenant, never a query or body field
    // SEAM-14 INV-AUZ-16: storage judges bindings in that tenant chain only; only its explicit ALLOW reaches the store
    let NamespaceGrant {
        tenant,
        namespace,
        permit,
        ..
    } = authorize_namespace(storage, session, reresolve, input, request)?;
    let route = input.row.path_template;
    tracing::info!(
        f.route = route,
        f.decision = "allow",
        f.policy_generation = permit.policy_generation(),
        f.caller_kind = ?session.principal_kind,
        f.home_tenant = %tenant.to_text(),
        f.namespace_id = %namespace.to_text(),
        "namespace metrics route: evaluate decided; reading the namespace's series"
    );
    // v1 takes no query parameter: refused, never ignored
    if input.query.is_some() {
        return Err(Refused::Field(nv_stx_mgmt_api::audit::FIELD_QUERY));
    }
    let Some(store) = store else {
        tracing::warn!(
            f.route = route,
            "namespace metrics route: no namespace metric store on this host; 503"
        );
        return Err(Refused::Code(err::ERR_DEPENDENCY_UNAVAILABLE));
    };
    // SEAM-18 INV-TEL-09: the allowed namespace's series only; the store renders under that namespace's scope
    match store.read(&namespace) {
        NsRead::Shown(NsExposition::Rendered(text)) => Ok(NsAnswer::Exposition(text)),
        NsRead::Shown(NsExposition::NotRecorded {
            series_dropped,
            unrecorded,
        }) => {
            // the recorder-wide counts stay in the agent's own (system-scope) log; the caller sees the text only
            tracing::info!(
                f.route = route,
                f.namespace_id = %namespace.to_text(),
                series_dropped,
                unrecorded,
                "namespace metrics route: no series of the namespace past a recorder limit; not recorded"
            );
            Ok(NsAnswer::NotRecorded)
        }
        // SEAM-18 INV-TEL-15: absent is never 0, so never an empty 200
        NsRead::Absent => Err(Refused::Code(err::ERR_CONCEALED_NOT_FOUND)),
        NsRead::NoSnapshot => {
            tracing::warn!(
                f.route = route,
                "namespace metrics route: no lb snapshot held; 503"
            );
            Err(Refused::Code(err::ERR_DEPENDENCY_UNAVAILABLE))
        }
        NsRead::RenderRefused => Err(Refused::Code(err::ERR_INTERNAL)),
    }
}
