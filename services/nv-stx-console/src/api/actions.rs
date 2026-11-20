//! The console's action gate (WP-D1-01 T3): which action each console route requires (SEAM-23 §11, the route
//! table's `ActionId` column) and whether that action is a read, and whether an administrator's role holds it. One
//! table, [`ROUTE_ACTIONS`], and one check in the router before any handler runs; the role is read from the store at
//! every request, so a role change applies to the next request, not at session expiry (nv-stx7's SEAM-14 and
//! nv-stx3's SEAM-23 conditions, 8 November 2026).
//!
//! - `console.admin` holds every route.
//! - `console.read-only` holds the rows marked `read` only. Read is the row's, never the HTTP method's: a `GET` that
//!   could confirm a live `user_code` (`?user_code=`), or that can return captured bytes (an artifact, a bundle), is
//!   not a read.
//! - An unknown role code holds no row.
//! - `/v1/me` and `/v1/auth/…` are the caller's own account: any administrator.
//! - A route the table does not list needs `console.admin` (deny by default).

use crate::store::ConsoleRole;

/// What a route requires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Required {
    /// The caller's own session and account.
    OwnAccount,
    /// A row of [`ROUTE_ACTIONS`].
    Action {
        /// The SEAM-23 §11 action (`console:…`, or `dev.session` for `/dev/v1`).
        action: &'static str,
        /// Whether `console.read-only` holds it.
        read: bool,
    },
    /// A route the table does not list.
    Unlisted,
}

/// One served console route and what it requires.
#[derive(Debug)]
pub(crate) struct RouteAction {
    /// The method (`*` = any).
    pub(crate) method: &'static str,
    /// The path; `*` is one non-empty segment.
    pub(crate) path: &'static str,
    /// `Some(q)`: the row matches only the exact query `q`; `None`: any query, or none.
    pub(crate) query: Option<&'static str>,
    /// The SEAM-23 §11 action.
    pub(crate) action: &'static str,
    /// Whether `console.read-only` holds it.
    pub(crate) read: bool,
}

const fn row(
    method: &'static str,
    path: &'static str,
    action: &'static str,
    read: bool,
) -> RouteAction {
    RouteAction {
        method,
        path,
        query: None,
        action,
        read,
    }
}

const DEVICES_READ: &str = "console:devices.read";
const DEVICES_APPROVE: &str = "console:devices.approve";
const DEVICES_ADMIN: &str = "console:devices.admin";
/// The SEAM-23 §3.4.3 "Registered to this console, different `MK`" row: approving a recovery re-authorization. No
/// route row requires it; approve (`console:devices.approve`) asks for it in addition ([`RECOVER`]). Not a read, so
/// `console.admin` holds it and `console.read-only` does not.
const DEVICES_RECOVER: &str = "console:devices.recover";
/// What approving a recovery re-authorization requires besides the approve route's own action.
pub(crate) const RECOVER: Required = Required::Action {
    action: DEVICES_RECOVER,
    read: false,
};
const DEV_SESSION: &str = "dev.session";
const ADMINISTRATORS_ADMIN: &str = "console:administrators.admin";
const TRUST_ADMIN: &str = "console:trust.admin";
const PACKAGES_IMPORT: &str = "console:packages.import";
const PACKAGES_ADMIN: &str = "console:packages.admin";
const JOBS_RUN: &str = "console:jobs.run";
const JOBS_READ: &str = "console:jobs.read";
const SOURCES_ADMIN: &str = "console:sources.admin";
const AUDIT_READ: &str = "console:audit.read";

/// Every console route this build serves behind a session, in SEAM-23 §11's order; the first matching row decides.
pub(crate) const ROUTE_ACTIONS: &[RouteAction] = &[
    // the pending list is a read; any other query (a `user_code` lookup confirms a live code) is approve-level
    RouteAction {
        method: "GET",
        path: "/v1/system/device-authorizations",
        query: Some("state=pending"),
        action: DEVICES_READ,
        read: true,
    },
    row(
        "GET",
        "/v1/system/device-authorizations",
        DEVICES_APPROVE,
        false,
    ),
    row(
        "GET",
        "/v1/system/device-authorizations/*",
        DEVICES_APPROVE,
        false,
    ),
    row(
        "POST",
        "/v1/system/device-authorizations/*/approve",
        DEVICES_APPROVE,
        false,
    ),
    row(
        "POST",
        "/v1/system/device-authorizations/*/deny",
        DEVICES_APPROVE,
        false,
    ),
    row("*", "/v1/system/enrollment-grants", DEVICES_APPROVE, false),
    row(
        "GET",
        "/v1/system/enrollment-grants/*",
        DEVICES_APPROVE,
        false,
    ),
    row(
        "POST",
        "/v1/system/enrollment-grants/*/revoke",
        DEVICES_APPROVE,
        false,
    ),
    row("GET", "/v1/system/registered-devices", DEVICES_READ, true),
    row("*", "/v1/system/registered-devices/*", DEVICES_ADMIN, false),
    row(
        "*",
        "/v1/system/registered-devices/*/desired-state",
        DEVICES_ADMIN,
        false,
    ),
    row(
        "POST",
        "/v1/system/registered-devices/*/credentials/revoke",
        DEVICES_ADMIN,
        false,
    ),
    // WP-D3-29 task 5: the device groups; list and get are reads, the GET rows before the `*` rows
    row("GET", "/v1/system/device-groups", DEVICES_READ, true),
    row("GET", "/v1/system/device-groups/*", DEVICES_READ, true),
    row("*", "/v1/system/device-groups", DEVICES_ADMIN, false),
    row("*", "/v1/system/device-groups/*", DEVICES_ADMIN, false),
    // WP-D3-29 task 4 (D329t-R1): S/trust, GET and PUT, never a read
    row("*", "/v1/system/trust", TRUST_ADMIN, false),
    // WP-D3-29 task 2: the package sources; no row is a read, so console.read-only holds none
    row("*", "/v1/system/package-sources", SOURCES_ADMIN, false),
    row("*", "/v1/system/package-sources/*", SOURCES_ADMIN, false),
    // WP-D3-29 task 2 slice 2: import by reference (§11 `S/plugin-packages` POST); not a read
    row("POST", "/v1/system/plugin-packages", PACKAGES_IMPORT, false),
    // slice 3a: the caller's own import operation; the only console operations are imports, so the import action
    row("GET", "/v1/operations/*", PACKAGES_IMPORT, false),
    // WP-D1-01 T3: the console's own administrators (console.admin only)
    row(
        "POST",
        "/v1/system/console-administrators",
        ADMINISTRATORS_ADMIN,
        false,
    ),
    row(
        "PATCH",
        "/v1/system/console-administrators/*",
        ADMINISTRATORS_ADMIN,
        false,
    ),
    // nv-stx3's ruling R1 + A1 (10 November 2026): the sys-scope metrics, console.admin only (not a read row)
    row("GET", "/v1/system/metrics", ADMINISTRATORS_ADMIN, false),
    // WP-D1-14 slice 7 (§3.22): uploads are `console:packages.import`, the cache `console:packages.admin`; none is a
    // read (a session view names the uploader's artifact)
    row(
        "POST",
        "/v1/system/plugin-packages/uploads",
        PACKAGES_IMPORT,
        false,
    ),
    row(
        "*",
        "/v1/system/plugin-packages/uploads/*",
        PACKAGES_IMPORT,
        false,
    ),
    row(
        "PUT",
        "/v1/system/plugin-packages/uploads/*/chunks/*",
        PACKAGES_IMPORT,
        false,
    ),
    row(
        "POST",
        "/v1/system/plugin-packages/uploads/*/complete",
        PACKAGES_IMPORT,
        false,
    ),
    row("GET", "/v1/system/package-cache", PACKAGES_ADMIN, false),
    // WP-D3-29 (§3.16.4): evicting one entry is `console:packages.admin`, never a read
    row(
        "DELETE",
        "/v1/system/package-cache/*",
        PACKAGES_ADMIN,
        false,
    ),
    // WP-D1-02 slice 1 (§3.22): a job's create, list and detail are `console:jobs.run`; its per-card states are
    // `console:jobs.read`, a read
    row("GET", "/v1/system/deployment-jobs", JOBS_RUN, false),
    row("POST", "/v1/system/deployment-jobs", JOBS_RUN, false),
    row("GET", "/v1/system/deployment-jobs/*", JOBS_RUN, false),
    row(
        "GET",
        "/v1/system/deployment-jobs/*/devices",
        JOBS_READ,
        true,
    ),
    // WP-D1-02 task 8: a profile deployment creates install jobs, so its create, list and detail are a job's,
    // `console:jobs.run`
    row("GET", "/v1/system/profile-deployments", JOBS_RUN, false),
    row("POST", "/v1/system/profile-deployments", JOBS_RUN, false),
    row("GET", "/v1/system/profile-deployments/*", JOBS_RUN, false),
    // §11 `S/audit` (`console:audit.read`), its `request_id` lookup only: a read (IDs, kind names and times, no details)
    row("GET", "/v1/system/audit", AUDIT_READ, true),
    // /dev/v1 (§11 `dev.session`): the listings are reads; items, bundles and anything that writes are not
    row("GET", "/dev/v1/sessions", DEV_SESSION, true),
    row("POST", "/dev/v1/sessions", DEV_SESSION, false),
    row("GET", "/dev/v1/sessions/*", DEV_SESSION, false),
    row("GET", "/dev/v1/sessions/*/os-actions", DEV_SESSION, true),
    // T6c/T6d card reads (nv-stx3's ruling, 10 November 2026): reads, so console.read-only holds them; `D/start` and
    // `D/stop` have no row and stay console.admin
    row(
        "GET",
        "/dev/v1/sessions/*/cards/*/capabilities",
        DEV_SESSION,
        true,
    ),
    row("GET", "/dev/v1/sessions/*/cards/*/state", DEV_SESSION, true),
    // S2.11: the card's processes, a read like the two above
    row(
        "GET",
        "/dev/v1/sessions/*/cards/*/processes",
        DEV_SESSION,
        true,
    ),
    // S2.11 slice 2: the card's dump list is a read like the two above (capture labels, never core bytes); a capture
    // writes a core file on the card, so it is not
    row("GET", "/dev/v1/sessions/*/cards/*/dumps", DEV_SESSION, true),
    row(
        "POST",
        "/dev/v1/sessions/*/cards/*/dumps",
        DEV_SESSION,
        false,
    ),
    // S2.11 slice 2b: a chunk of a core file is not a read for this gate: the core may hold the provider's secrets
    // (`may_contain_secrets`), so console.read-only never holds it
    row(
        "GET",
        "/dev/v1/sessions/*/cards/*/dumps/*/core",
        DEV_SESSION,
        false,
    ),
    // S2.11 slice 3: a profile samples a provider process on the card (and may hold its secrets), so it is not a read
    row(
        "POST",
        "/dev/v1/sessions/*/cards/*/profiles",
        DEV_SESSION,
        false,
    ),
    // Test-clock slice (c) of SEAM-06: the card's test-clock script read is a read like the card reads above; its set
    // changes the card's development clock, so it is not
    row(
        "GET",
        "/dev/v1/sessions/*/cards/*/test-clock",
        DEV_SESSION,
        true,
    ),
    row(
        "PUT",
        "/dev/v1/sessions/*/cards/*/test-clock",
        DEV_SESSION,
        false,
    ),
    row("GET", "/dev/v1/sessions/*/readiness", DEV_SESSION, true),
    row("POST", "/dev/v1/sessions/*/os-actions", DEV_SESSION, false),
    row("GET", "/dev/v1/sessions/*/builds", DEV_SESSION, true),
    row("POST", "/dev/v1/sessions/*/builds", DEV_SESSION, false),
    row("GET", "/dev/v1/sessions/*/builds/*", DEV_SESSION, false),
    row(
        "POST",
        "/dev/v1/sessions/*/builds/*/cancel",
        DEV_SESSION,
        false,
    ),
    row("GET", "/dev/v1/sessions/*/runs", DEV_SESSION, true),
    row("POST", "/dev/v1/sessions/*/runs", DEV_SESSION, false),
    row("GET", "/dev/v1/sessions/*/runs/*", DEV_SESSION, false),
    row(
        "POST",
        "/dev/v1/sessions/*/runs/*/cancel",
        DEV_SESSION,
        false,
    ),
    row("GET", "/dev/v1/sessions/*/faults", DEV_SESSION, true),
    row("POST", "/dev/v1/sessions/*/faults", DEV_SESSION, false),
    row("GET", "/dev/v1/sessions/*/faults/*", DEV_SESSION, false),
    row("DELETE", "/dev/v1/sessions/*/faults/*", DEV_SESSION, false),
    row("GET", "/dev/v1/sessions/*/artifacts", DEV_SESSION, true),
    row("POST", "/dev/v1/sessions/*/artifacts", DEV_SESSION, false),
    row("GET", "/dev/v1/sessions/*/artifacts/*", DEV_SESSION, false),
    // S2.6: D/deployments; the list is a read, the create and the item are not (the create also needs
    // `console:jobs.run`, checked in its handler as S/deployment-jobs checks it)
    row("GET", "/dev/v1/sessions/*/deployments", DEV_SESSION, true),
    row("POST", "/dev/v1/sessions/*/deployments", DEV_SESSION, false),
    row(
        "GET",
        "/dev/v1/sessions/*/deployments/*",
        DEV_SESSION,
        false,
    ),
    row("*", "/dev/v1/sessions/*/bundles", DEV_SESSION, false),
    row("GET", "/dev/v1/sessions/*/bundles/*", DEV_SESSION, false),
    // S2.13 EX-D1-15: the export answers a captured document, so it is not a read
    row(
        "POST",
        "/dev/v1/sessions/*/bundles/*/export",
        DEV_SESSION,
        false,
    ),
    row(
        "*",
        "/dev/v1/sessions/*/core-bootstraps",
        DEV_SESSION,
        false,
    ),
    row(
        "GET",
        "/dev/v1/sessions/*/core-bootstraps/*",
        DEV_SESSION,
        false,
    ),
];

/// Whether `path` matches `pattern` segment by segment (`*` = one non-empty segment).
pub(crate) fn matches(pattern: &str, path: &str) -> bool {
    let (mut p, mut t) = (pattern.split('/'), path.split('/'));
    loop {
        match (p.next(), t.next()) {
            (None, None) => return true,
            (Some("*"), Some(seg)) if !seg.is_empty() => {}
            (Some(a), Some(b)) if a == b => {}
            _ => return false,
        }
    }
}

/// What the route `method` `target` requires.
pub(crate) fn required(method: &str, target: &str) -> Required {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if path == "/v1/me" || path.starts_with("/v1/me/") || path.starts_with("/v1/auth/") {
        return Required::OwnAccount;
    }
    ROUTE_ACTIONS
        .iter()
        .find(|r| {
            (r.method == "*" || r.method == method)
                && matches(r.path, path)
                && r.query.is_none_or(|q| q == query)
        })
        .map_or(Required::Unlisted, |r| Required::Action {
            action: r.action,
            read: r.read,
        })
}

/// Whether `role` holds what `need` requires.
pub(crate) fn holds(role: ConsoleRole, need: Required) -> bool {
    match (role, need) {
        (_, Required::OwnAccount) | (ConsoleRole::Admin, _) => true,
        (ConsoleRole::ReadOnly, Required::Action { read, .. }) => read,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One request per route the router serves behind a session (api.rs `route`), with what §11 makes it.
    const SERVED: &[(&str, &str, &str, bool)] = &[
        (
            "GET",
            "/v1/system/device-authorizations?state=pending",
            DEVICES_READ,
            true,
        ),
        (
            "GET",
            "/v1/system/device-authorizations?user_code=ABCD-EFGH",
            DEVICES_APPROVE,
            false,
        ),
        (
            "GET",
            "/v1/system/device-authorizations?state=pending&user_code=A",
            DEVICES_APPROVE,
            false,
        ),
        (
            "GET",
            "/v1/system/device-authorizations/dz_x",
            DEVICES_APPROVE,
            false,
        ),
        (
            "POST",
            "/v1/system/device-authorizations/dz_x/approve",
            DEVICES_APPROVE,
            false,
        ),
        (
            "POST",
            "/v1/system/device-authorizations/dz_x/deny",
            DEVICES_APPROVE,
            false,
        ),
        (
            "POST",
            "/v1/system/enrollment-grants",
            DEVICES_APPROVE,
            false,
        ),
        (
            "GET",
            "/v1/system/enrollment-grants",
            DEVICES_APPROVE,
            false,
        ),
        (
            "GET",
            "/v1/system/enrollment-grants/eg_x",
            DEVICES_APPROVE,
            false,
        ),
        (
            "POST",
            "/v1/system/enrollment-grants/eg_x/revoke",
            DEVICES_APPROVE,
            false,
        ),
        ("GET", "/v1/system/registered-devices", DEVICES_READ, true),
        (
            "GET",
            "/v1/system/registered-devices?group=a",
            DEVICES_READ,
            true,
        ),
        (
            "GET",
            "/v1/system/registered-devices/nd_x",
            DEVICES_ADMIN,
            false,
        ),
        (
            "PATCH",
            "/v1/system/registered-devices/nd_x",
            DEVICES_ADMIN,
            false,
        ),
        (
            "DELETE",
            "/v1/system/registered-devices/nd_x",
            DEVICES_ADMIN,
            false,
        ),
        (
            "POST",
            "/v1/system/registered-devices/nd_x/credentials/revoke",
            DEVICES_ADMIN,
            false,
        ),
        ("GET", "/v1/system/device-groups", DEVICES_READ, true),
        ("GET", "/v1/system/device-groups/gp_x", DEVICES_READ, true),
        ("POST", "/v1/system/device-groups", DEVICES_ADMIN, false),
        (
            "PATCH",
            "/v1/system/device-groups/gp_x",
            DEVICES_ADMIN,
            false,
        ),
        (
            "DELETE",
            "/v1/system/device-groups/gp_x",
            DEVICES_ADMIN,
            false,
        ),
        ("GET", "/v1/system/package-sources", SOURCES_ADMIN, false),
        ("POST", "/v1/system/package-sources", SOURCES_ADMIN, false),
        (
            "GET",
            "/v1/system/package-sources/po_x",
            SOURCES_ADMIN,
            false,
        ),
        (
            "PATCH",
            "/v1/system/package-sources/po_x",
            SOURCES_ADMIN,
            false,
        ),
        (
            "DELETE",
            "/v1/system/package-sources/po_x",
            SOURCES_ADMIN,
            false,
        ),
        ("POST", "/v1/system/plugin-packages", PACKAGES_IMPORT, false),
        ("GET", "/v1/operations/op_x", PACKAGES_IMPORT, false),
        (
            "POST",
            "/v1/system/console-administrators",
            ADMINISTRATORS_ADMIN,
            false,
        ),
        (
            "PATCH",
            "/v1/system/console-administrators/pr_x",
            ADMINISTRATORS_ADMIN,
            false,
        ),
        ("GET", "/v1/system/metrics", ADMINISTRATORS_ADMIN, false),
        ("GET", "/dev/v1/sessions", DEV_SESSION, true),
        ("POST", "/dev/v1/sessions", DEV_SESSION, false),
        ("GET", "/dev/v1/sessions/ds_x", DEV_SESSION, false),
        ("GET", "/v1/system/trust", TRUST_ADMIN, false),
        ("PUT", "/v1/system/trust", TRUST_ADMIN, false),
        ("GET", "/dev/v1/sessions/ds_x/os-actions", DEV_SESSION, true),
        (
            "POST",
            "/dev/v1/sessions/ds_x/os-actions",
            DEV_SESSION,
            false,
        ),
        (
            "GET",
            "/dev/v1/sessions/ds_x/cards/nd_x/capabilities",
            DEV_SESSION,
            true,
        ),
        (
            "GET",
            "/dev/v1/sessions/ds_x/cards/nd_x/state",
            DEV_SESSION,
            true,
        ),
        (
            "GET",
            "/dev/v1/sessions/ds_x/cards/nd_x/processes",
            DEV_SESSION,
            true,
        ),
        (
            "GET",
            "/dev/v1/sessions/ds_x/cards/nd_x/dumps",
            DEV_SESSION,
            true,
        ),
        (
            "POST",
            "/dev/v1/sessions/ds_x/cards/nd_x/dumps",
            DEV_SESSION,
            false,
        ),
        (
            "GET",
            "/dev/v1/sessions/ds_x/cards/nd_x/dumps/cp_x/core?offset=0&length=61440",
            DEV_SESSION,
            false,
        ),
        (
            "POST",
            "/dev/v1/sessions/ds_x/cards/nd_x/profiles",
            DEV_SESSION,
            false,
        ),
        (
            "GET",
            "/dev/v1/sessions/ds_x/cards/nd_x/test-clock",
            DEV_SESSION,
            true,
        ),
        (
            "PUT",
            "/dev/v1/sessions/ds_x/cards/nd_x/test-clock",
            DEV_SESSION,
            false,
        ),
        ("GET", "/dev/v1/sessions/ds_x/builds", DEV_SESSION, true),
        ("POST", "/dev/v1/sessions/ds_x/builds", DEV_SESSION, false),
        ("GET", "/dev/v1/sessions/ds_x/builds/1", DEV_SESSION, false),
        (
            "POST",
            "/dev/v1/sessions/ds_x/builds/1/cancel",
            DEV_SESSION,
            false,
        ),
        ("GET", "/dev/v1/sessions/ds_x/runs", DEV_SESSION, true),
        ("POST", "/dev/v1/sessions/ds_x/runs", DEV_SESSION, false),
        ("GET", "/dev/v1/sessions/ds_x/runs/1", DEV_SESSION, false),
        (
            "POST",
            "/dev/v1/sessions/ds_x/runs/1/cancel",
            DEV_SESSION,
            false,
        ),
        ("GET", "/dev/v1/sessions/ds_x/faults", DEV_SESSION, true),
        ("POST", "/dev/v1/sessions/ds_x/faults", DEV_SESSION, false),
        ("GET", "/dev/v1/sessions/ds_x/faults/1", DEV_SESSION, false),
        (
            "DELETE",
            "/dev/v1/sessions/ds_x/faults/1",
            DEV_SESSION,
            false,
        ),
        ("GET", "/dev/v1/sessions/ds_x/artifacts", DEV_SESSION, true),
        (
            "POST",
            "/dev/v1/sessions/ds_x/artifacts",
            DEV_SESSION,
            false,
        ),
        (
            "GET",
            "/dev/v1/sessions/ds_x/artifacts/sha256:00",
            DEV_SESSION,
            false,
        ),
        (
            "GET",
            "/dev/v1/sessions/ds_x/deployments",
            DEV_SESSION,
            true,
        ),
        (
            "POST",
            "/dev/v1/sessions/ds_x/deployments",
            DEV_SESSION,
            false,
        ),
        (
            "GET",
            "/dev/v1/sessions/ds_x/deployments/dj_x",
            DEV_SESSION,
            false,
        ),
        ("POST", "/dev/v1/sessions/ds_x/bundles", DEV_SESSION, false),
        ("GET", "/dev/v1/sessions/ds_x/bundles", DEV_SESSION, false),
        ("GET", "/dev/v1/sessions/ds_x/bundles/1", DEV_SESSION, false),
        (
            "POST",
            "/dev/v1/sessions/ds_x/bundles/1/export",
            DEV_SESSION,
            false,
        ),
        (
            "POST",
            "/dev/v1/sessions/ds_x/core-bootstraps",
            DEV_SESSION,
            false,
        ),
        (
            "GET",
            "/dev/v1/sessions/ds_x/core-bootstraps",
            DEV_SESSION,
            false,
        ),
        (
            "GET",
            "/dev/v1/sessions/ds_x/core-bootstraps/1",
            DEV_SESSION,
            false,
        ),
        (
            "POST",
            "/v1/system/plugin-packages/uploads",
            PACKAGES_IMPORT,
            false,
        ),
        (
            "GET",
            "/v1/system/plugin-packages/uploads/pu_x",
            PACKAGES_IMPORT,
            false,
        ),
        (
            "DELETE",
            "/v1/system/plugin-packages/uploads/pu_x",
            PACKAGES_IMPORT,
            false,
        ),
        (
            "PUT",
            "/v1/system/plugin-packages/uploads/pu_x/chunks/0",
            PACKAGES_IMPORT,
            false,
        ),
        (
            "POST",
            "/v1/system/plugin-packages/uploads/pu_x/complete",
            PACKAGES_IMPORT,
            false,
        ),
        ("GET", "/v1/system/package-cache", PACKAGES_ADMIN, false),
        ("GET", "/v1/system/deployment-jobs", JOBS_RUN, false),
        ("POST", "/v1/system/deployment-jobs", JOBS_RUN, false),
        ("GET", "/v1/system/deployment-jobs/dj_x", JOBS_RUN, false),
        (
            "GET",
            "/v1/system/deployment-jobs/dj_x/devices",
            JOBS_READ,
            true,
        ),
        ("GET", "/v1/system/profile-deployments", JOBS_RUN, false),
        ("POST", "/v1/system/profile-deployments", JOBS_RUN, false),
        (
            "GET",
            "/v1/system/profile-deployments/dj_x",
            JOBS_RUN,
            false,
        ),
        (
            "DELETE",
            "/v1/system/package-cache/sha256:0000000000000000000000000000000000000000000000000000000000000000",
            PACKAGES_ADMIN,
            false,
        ),
        ("GET", "/v1/system/audit?request_id=rq_x", AUDIT_READ, true),
        ("GET", "/v1/system/audit", AUDIT_READ, true),
    ];

    #[test]
    fn every_served_route_has_its_row_and_an_unlisted_route_is_denied() {
        for &(method, target, action, read) in SERVED {
            assert_eq!(
                required(method, target),
                Required::Action { action, read },
                "{method} {target}"
            );
        }
        assert_eq!(required("GET", "/v1/me"), Required::OwnAccount);
        assert_eq!(
            required("DELETE", "/v1/auth/sessions/current"),
            Required::OwnAccount
        );
        // deny by default: an empty ID segment, an unknown path, a method no row names; D/start and D/stop stay
        // console.admin, and a card read's write method or empty card segment has no row
        for (method, target) in [
            ("GET", "/v1/system/registered-devices/"),
            ("GET", "/v1/system/unknown"),
            ("POST", "/v1/system/registered-devices"),
            ("PUT", "/dev/v1/sessions"),
            ("POST", "/v1/system/audit"),
            ("POST", "/dev/v1/sessions/ds_x/start"),
            ("POST", "/dev/v1/sessions/ds_x/stop"),
            ("POST", "/dev/v1/sessions/ds_x/cards/nd_x/state"),
            ("POST", "/dev/v1/sessions/ds_x/cards/nd_x/processes"),
            ("GET", "/dev/v1/sessions/ds_x/cards//processes"),
            ("DELETE", "/dev/v1/sessions/ds_x/cards/nd_x/dumps"),
            ("GET", "/dev/v1/sessions/ds_x/cards//dumps"),
            ("POST", "/dev/v1/sessions/ds_x/cards//dumps"),
            ("GET", "/dev/v1/sessions/ds_x/cards/nd_x/profiles"),
            ("POST", "/dev/v1/sessions/ds_x/cards//profiles"),
            ("POST", "/dev/v1/sessions/ds_x/cards/nd_x/test-clock"),
            ("DELETE", "/dev/v1/sessions/ds_x/cards/nd_x/test-clock"),
            ("PUT", "/dev/v1/sessions/ds_x/cards//test-clock"),
            ("GET", "/dev/v1/sessions/ds_x/cards//capabilities"),
        ] {
            let need = required(method, target);
            assert_eq!(need, Required::Unlisted, "{method} {target}");
            assert!(!holds(ConsoleRole::ReadOnly, need));
        }
    }

    #[test]
    fn each_role_holds_what_its_preset_names() {
        use ConsoleRole::{Admin, ReadOnly, Unknown};
        let read = Required::Action {
            action: DEVICES_READ,
            read: true,
        };
        let write = Required::Action {
            action: DEVICES_ADMIN,
            read: false,
        };
        for need in [Required::OwnAccount, read, write, Required::Unlisted] {
            assert!(holds(Admin, need), "{need:?}");
        }
        assert!(holds(ReadOnly, Required::OwnAccount));
        assert!(holds(ReadOnly, read));
        assert!(!holds(ReadOnly, write));
        assert!(!holds(ReadOnly, Required::Unlisted));
        assert!(holds(Unknown(9), Required::OwnAccount));
        assert!(!holds(Unknown(9), read));
        assert!(!holds(Unknown(0), write));
    }

    /// Per SEAM-23 §3.4.3, `console:devices.recover` is held by `console.admin` only (ALLOW), never by `console.read-only`
    /// or an unknown role (DENY); no route row requires it, so it is never a route's gate.
    #[test]
    fn only_console_admin_holds_devices_recover() {
        use ConsoleRole::{Admin, ReadOnly, Unknown};
        assert_eq!(
            RECOVER,
            Required::Action {
                action: "console:devices.recover",
                read: false
            }
        );
        assert!(holds(Admin, RECOVER));
        assert!(!holds(ReadOnly, RECOVER));
        assert!(!holds(Unknown(3), RECOVER));
        assert!(ROUTE_ACTIONS.iter().all(|r| r.action != DEVICES_RECOVER));
    }
}
