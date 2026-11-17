//! The CP-019 broker rows of `agent.mgmt.cluster` (S4.2; XO ruling A, 17 November 2026): `POST /v1/search`,
//! `GET B/metadata-indexes` and `GET B/version-counts`, each `ProductDispatch(Metadata)` at cluster authority only.
//!
//! - **Why cluster.** CP-019's broker admits a namespace only through the forwarded principal's `Active` membership. A
//!   node session's principal is the node administrator, who is no namespace member, and a tenant member cannot log in
//!   on the node listener, so at node authority these rows could only ever answer the concealed 404. On
//!   `agent.mgmt` they are misdirected (421 `MGT_AUTHORITY_MISMATCH`, before any handler).
//! - **Served here.** No provider process serves `metadata` ([`super::cluster_dispatch::instance_of`] stays `None`): the
//!   agent answers these rows itself, intercepted before the provider dispatch, over its existing broker client
//!   (`storage.broker.local`, [`super::search::BrokerClient`]).
//! - **Principal.** The verified cluster session's principal, never a path, query or body word. The scope's tenant is
//!   still the `tenant_id` the caller names (SEAM-03 OD-MD-36); the broker's membership check is the tenancy check, and
//!   every scope, bucket or authorization miss comes back as its one concealed 404.

use nv_stx_auth::cluster_session::VerifiedClusterSession;
use nv_stx_errors::err;
use nv_stx_mgmt_api::discovery::ProviderRole;
use nv_stx_mgmt_api::route::{RouteClass, RouteSpec};

use super::local::{ClaimHost, Refusal};
use super::session::Answer;

/// `POST /v1/search`.
const SEARCH: &str = "search.query";
/// `GET B/metadata-indexes`.
const INDEXES: &str = "namespaces.buckets.metadata_indexes.list";
/// `GET B/version-counts`.
const VERSION_COUNTS: &str = "namespaces.buckets.version_counts.get";

/// Whether `row` is one the agent answers through the CP-019 broker: class `ProductDispatch(Metadata)`.
pub(crate) fn is_broker_row(row: &RouteSpec) -> bool {
    matches!(
        row.class,
        RouteClass::ProductDispatch {
            role: ProviderRole::Metadata
        }
    )
}

/// One broker row of a verified cluster session: `params` are the row's path parameters, `query` the target's query
/// string (without `?`), `body` the request body.
pub(crate) async fn broker_route(
    host: &ClaimHost,
    row: &RouteSpec,
    params: &[(&'static str, &str)],
    query: Option<&str>,
    body: &[u8],
    session: &VerifiedClusterSession,
) -> Answer {
    let param = |name: &str| {
        params
            .iter()
            .find_map(|(k, v)| (*k == name).then_some(*v))
            .unwrap_or_default()
    };
    // SEAM-17 INV-MGT-03: the cluster session's principal, verified by this listener, is the only one forwarded
    let principal = session.principal_id;
    match row.operation.0 {
        SEARCH => super::search::search(body, principal, host).await,
        INDEXES => {
            super::indexes::list(
                param("namespace_id"),
                param("bucket_id"),
                query,
                principal,
                host,
            )
            .await
        }
        VERSION_COUNTS => {
            super::version_counts::get(
                param("namespace_id"),
                param("bucket_id"),
                query,
                principal,
                host,
            )
            .await
        }
        // SEAM-17 INV-MGT-34: a metadata row with no handler here is planned (501), never a silent no-op
        _ => {
            tracing::warn!(
                f.route = row.path_template,
                f.operation = row.operation.0,
                f.status = 501,
                "broker route: a metadata row the agent has no handler for; ERR_FEATURE_PLANNED"
            );
            Answer::Refused(Refusal::problem(err::ERR_FEATURE_PLANNED))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The three operations this module serves are exactly the registry's `ProductDispatch(Metadata)` rows, each at
    /// cluster authority only.
    #[test]
    fn the_broker_rows_are_the_registrys_cluster_only_metadata_rows() {
        let mut ops: Vec<&str> = nv_stx_mgmt_api::ROUTES
            .iter()
            .filter(|r| is_broker_row(r))
            .map(|r| {
                assert!(
                    r.authorities.cluster && !r.authorities.node,
                    "{}",
                    r.operation.0
                );
                assert!(r.roles.is_empty(), "{}", r.operation.0);
                r.operation.0
            })
            .collect();
        ops.sort_unstable();
        assert_eq!(ops, [INDEXES, VERSION_COUNTS, SEARCH]);
    }
}
