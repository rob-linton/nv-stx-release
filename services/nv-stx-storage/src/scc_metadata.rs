//! Storage's end of its supervisor channel (SEAM-17 §3.21.1; SEAM-19 §3.7; SEAM-12 `svc.supervisor` 0x0005) for the
//! linked CP-019 metadata handler: `Hello` → `HelloAck` offering `mgmt-handler.v1:metadata`, then `ProductDispatch`
//! (role `metadata`) → `ProductDispatchResult` (§3.2.1; KMS slice 2e (ii-a1), nv-stx5's placement of 13 November 2026).
//! It also answers `StorageDiscoveryQuery` with one `StorageDiscoveryReport` from a read-only discovery pass (S1.6
//! task 5, `crate::scc_discovery`). The other SCC messages (`Readiness`, `Drain`, ...) are not served here yet.
//!
//! - **Socket**: `/run/nv-stx/supervisor/storage/supervisor.sock`, `AF_UNIX` `SOCK_SEQPACKET`, bound through the SEAM-12
//!   `Binder` (registry row 0x0005, role `storage`) with group `nvstx-agent`; the release's `tmpfiles.d` creates
//!   `supervisor/storage/` (2750 `nvstx-storage:nvstx-agent`), and the `Binder` re-checks every directory from the
//!   runtime directory down (SEAM-12 INV-NET-05). Nothing here creates a directory. The setgid bit makes the socket
//!   born with group `nvstx-agent`, so the `Binder`'s chown to it needs no membership: `nvstx-storage` is no member of
//!   `nvstx-agent`, and a 0750 directory made that chown `EPERM` (`SocketGroupDenied`, S1.18 B2).
//! - **Peer**: after `accept`, the `SO_PEERCRED` uid must be the `nvstx-agent` account's (`/etc/passwd`, read once at
//!   start), judged before any byte is read; a refused connection is closed unread. The origin a dispatch carries is
//!   trusted only because this peer is the agent.
//! - **Packets**: one `ScMessage` per packet, at most 64 KiB, refused before decoding when larger (the connection is
//!   closed). At most [`MAX_AGENT_CONNECTIONS`] connections are served at once.
//! - **Session**: it must open with `Hello` (protocol major 1); a second `Hello`, a dispatch before `Hello`, a message
//!   the role does not accept or an undecodable packet closes it unanswered. A dispatch is refused alone, answered with
//!   a SEAM-20 problem document, and the session continues (§3.2.1 rules 1-3): a missing, repeated or out-of-order part,
//!   a part of an unknown or closed request, a header (role, origin) that changes between parts, a total over 1 MiB +
//!   64 KiB, more than 32 open. A part whose own `request_id` is malformed cannot be answered and is dropped (logged).
//! - **Before any handler** (the SEAM-17 owners' ruling, 13 November 2026), in this order: the origin is present and well
//!   formed (`check_origin`); the role is `metadata` or `authorization` (anything else a protocol violation); the request
//!   decodes and passes every field rule; its `request_id` is the SCC part's; an `authorization` operation is one
//!   storage serves, `internal.auz.session_resolve` (S1.18 step 4, `crate::scc_session`) or the issuer's
//!   `internal.auz.account_lookup`, `internal.auz.session_issue` and `internal.auz.realm_confirm` (`crate::scc_issue`)
//!   (every other is
//!   `ERR_UNSUPPORTED`, never a silent no-op); and the role's allowlist ([`allowed`] for `metadata`,
//!   `scc_session::allowed` for `authorization`), keyed by origin and deny by default, names its operation. Each refusal
//!   is logged with the origin (code, provider, digest) and the operation, never the body.
//! - **HelloAck**: role `Storage`, this pid, the launch's `NVSTX_INSTANCE_TOKEN` (read once at start, never logged), the
//!   interim loaded-artifact digest (SHA-256 of this executable, as nv-stx-kms does until the SEAM-19 manifest digest
//!   reaches the process), this release's version, `mgmt-handler.v1:metadata`, `mgmt-handler.v1:authorization` and
//!   `capability-report.v1`.
//! - **CapabilityQuery** (S4.13 slice 1; R32/R32a): answered with exactly one `CapabilityReport` from the answer decided
//!   once at start (`crate::capability`): the held report, or the explicit absent answer; with no definite answer held
//!   the session is closed unanswered. Discovery never runs per query.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use aws_lc_rs::digest::{Context, SHA256};
use nv_stx_config::instance_token::{INSTANCE_TOKEN_ENV, InstanceToken};
use nv_stx_errors::{ErrorCode, auz, err};
use nv_stx_metadata::records::cluster_membership::AdminOp;
use nv_stx_mgmt_api::dispatch::{self, DispatchRefusal, DispatchRequest, DispatchResponse};
use nv_stx_mgmt_api::scc::{
    self, ARTIFACT_DIGEST_LEN, Assembled, DispatchAssembler, HOST_METHOD_METADATA_DISPATCH,
    HandlerRole, HelloAck, MAX_PACKET_BYTES, Origin, PartRefusal, Refused, Role,
    SCC_PROTOCOL_MAJOR, SCC_PROTOCOL_MINOR, ScBody, StorageDiscoveryReport, split_dispatch_result,
};
use nv_stx_net::bind::{BindPlan, UnixSeqpacketConn, UnixSeqpacketListener, bind_unix_seqpacket};
use nv_stx_net::proc_ids::{self, ProcessIds};
use nv_stx_net::registry::{self, ListenerId};
use nv_stx_types::topology::ServiceRole;
use prost::Message as _;

/// The runtime directory the supervisor socket lives under (SEAM-19 §3.7).
pub(crate) const RUNTIME_DIR: &str = "/run/nv-stx";
/// The agent's account and the socket's group (SEAM-19 §3.7, §3.9).
pub(crate) const AGENT_ACCOUNT: &str = "nvstx-agent";
/// SEAM-12 `svc.supervisor`.
const SUPERVISOR_ROW: ListenerId = ListenerId(0x0005);
/// Agent connections served at once.
const MAX_AGENT_CONNECTIONS: usize = 2;
/// Largest executable read for the interim artifact digest.
const EXE_MAX: u64 = 1 << 30;

/// The one operation CP-023 may name through `metadata.dispatch` (KMS slice 2e).
pub(crate) const OP_PROFILE_UPDATE: &str = "metadata.namespace_security_profile.update";
/// The forwarding provider admitted to name it.
const CP_023: &str = "cp-023";

/// CP-019's dispatch allowlist (the SEAM-17 owners' ruling, 13 November 2026): deny by default, keyed by origin, a
/// provider by `(provider_code, provider)` and never by its release digest. Adding an entry is a row here in a reviewed
/// PR. The agent's own (host) dispatches are served two operations, the test-clock frontier's (`test_clock_frontier`)
/// and the test-clock script's (`test_clock_script`).
// The owners' ruling: an origin attests who caused the dispatch and grants nothing; this table decides
pub(crate) fn allowed(origin: &Origin, operation: &str) -> bool {
    const PROVIDER: &[(u32, &str, &str)] = &[
        (HOST_METHOD_METADATA_DISPATCH, CP_023, OP_PROFILE_UPDATE),
        // S2.7 task 3 slice 1: the bucket owner's binding create
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            plugin_binding::OP_BINDING_CREATE,
        ),
        // S2.7 task 3 slice 3: the bucket owner's binding enable and disable
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            plugin_binding::OP_BINDING_ENABLE,
        ),
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            plugin_binding::OP_BINDING_DISABLE,
        ),
        // S2.7 task 3 slice 4: the bucket owner's binding config read and change
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            plugin_binding::OP_BINDING_CONFIG_GET,
        ),
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            plugin_binding::OP_BINDING_CONFIG_UPDATE,
        ),
        // S2.9 G3: the bucket owner's binding config options query (a read)
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            plugin_binding::OP_BINDING_CONFIG_OPTIONS,
        ),
        // the bucket owner's read of one binding (ADMIN §5 L167; nv-stx5's SEAM-03 conditions of 19 November 2026)
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            plugin_binding::OP_BINDING_GET,
        ),
        // S2.7 task 3 slice 1: the tenant root's installation create
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            tenant_installation::OP_INSTALLATION_CREATE,
        ),
        // S2.7 task 3 lend: the tenant root's installation enable and disable
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            tenant_installation::OP_INSTALLATION_ENABLE,
        ),
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            tenant_installation::OP_INSTALLATION_DISABLE,
        ),
        // S3.6 task 1: the tenant root's installation get and list (read-only, owner-checked by CP-019)
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            tenant_installation::OP_INSTALLATION_GET,
        ),
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            tenant_installation::OP_INSTALLATION_LIST,
        ),
        // (S4.7 slice 5) the tenant root's role-binding create and revoke (nv-stx5's SEAM-03 ruling, purpose 26)
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            role_binding::OP_ROLE_BINDING_CREATE,
        ),
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            role_binding::OP_ROLE_BINDING_REVOKE,
        ),
        // (S4.3 slices (a)+(b)) one key-rewrap step; the decision is CP-019's (purpose 48), in the step's admit
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            key_rewrap::OP_KEY_REWRAP,
        ),
        // (S4.10b2-1) the record of one KMS-accepted key-domain registration; storage verifies the relayed assertion
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            security_domain_registration::OP_SDR_RECORD,
        ),
        // (S4.10b2-1b) its pre-KMS check, reads only; storage verifies the relayed assertion first
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            security_domain_registration::OP_SDR_CHECK,
        ),
        // (S4.18 B4) the backup-policy create, relayed by CP-005 only
        (
            HOST_METHOD_METADATA_DISPATCH,
            backup_policy::CP_005,
            backup_policy::OP_BACKUP_POLICY_CREATE,
        ),
        // (S4.18 B3a; nv-stx's verify-ids ruling (A)) the policy's IDs, read-only and owner-checked, relayed by CP-005
        // only (the agent relays it only inside an open verify)
        (
            HOST_METHOD_METADATA_DISPATCH,
            policy_get::CP_005,
            dispatch::OPERATION_BACKUP_POLICY_GET,
        ),
        // (S4.18 T2-1d-3b) the owner's checkpoint open and its state read, relayed by CP-005 only, each inside its own
        // route (`dispatch::BOUND_INNER_OPERATIONS`)
        (
            HOST_METHOD_METADATA_DISPATCH,
            backups::CP_005,
            dispatch::OPERATION_BACKUP_OPEN,
        ),
        (
            HOST_METHOD_METADATA_DISPATCH,
            backups::CP_005,
            dispatch::OPERATION_BACKUP_GET,
        ),
        // (S4.18 T5-2) the owner's import admission and its state read, relayed by CP-005 only, each inside its own
        // route (`dispatch::BOUND_INNER_OPERATIONS`)
        (
            HOST_METHOD_METADATA_DISPATCH,
            imports::CP_005,
            dispatch::OPERATION_IMPORT_ADMIT,
        ),
        (
            HOST_METHOD_METADATA_DISPATCH,
            imports::CP_005,
            dispatch::OPERATION_IMPORT_GET,
        ),
        // (S4.18 T4-1c) the owner's restore create, read and abort, relayed by CP-005 only, each inside its own route
        (
            HOST_METHOD_METADATA_DISPATCH,
            restores::CP_005,
            dispatch::OPERATION_RESTORE_CREATE,
        ),
        (
            HOST_METHOD_METADATA_DISPATCH,
            restores::CP_005,
            dispatch::OPERATION_RESTORE_GET,
        ),
        (
            HOST_METHOD_METADATA_DISPATCH,
            restores::CP_005,
            dispatch::OPERATION_RESTORE_ABORT,
        ),
        // (S4.18 T4-2) the owner's restore validate and start, relayed by CP-005 only, each inside its own route
        (
            HOST_METHOD_METADATA_DISPATCH,
            restores::CP_005,
            dispatch::OPERATION_RESTORE_VALIDATE,
        ),
        (
            HOST_METHOD_METADATA_DISPATCH,
            restores::CP_005,
            dispatch::OPERATION_RESTORE_START,
        ),
        // (S4.18 B3a) the repository read, relayed by CP-005 only inside an open verify; (F1) a `backup-loopback` build
        // only (`dev-gate` implies it)
        #[cfg(feature = "backup-loopback")]
        (
            nv_stx_mgmt_api::scc::HOST_METHOD_REPOSITORY_GET,
            repository_get::CP_005,
            dispatch::OPERATION_REPOSITORY_GET,
        ),
        // WP-D3-19 task 2 (XO ruling R, 14 November 2026): the tenant and namespace limits reads and the namespace
        // change; (S4.2-B) and a tenant's change, a super administrator's only (CP-019 decides it on the locked
        // System bindings), with its T2 audit event
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            limits::OP_TENANT_LIMITS_UPDATE,
        ),
        // (S4.2-C) the System super-admin grant: a super administrator's, or the system root's single-use first one
        // (CP-019 decides it on the locked System rows and the SystemFirstGrant marker), with its T2 audit event
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            system_role_binding::OP_SYSTEM_ROLE_BINDING_CREATE,
        ),
        // (S3.6 slice 1a) a super administrator's tenant create (CP-019 decides it on the locked System rows; the
        // tenant and its root are drawn in the kernel's TenantCreate grant), with its T2 audit event
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            tenant_create::OP_TENANT_CREATE,
        ),
        // (S3.6 slice 1b) a super administrator's namespace create in the path's tenant (decided as the tenant create;
        // the namespace is drawn in the kernel's NamespaceCreate grant), with its T2 audit event
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            namespace_create::OP_NAMESPACE_CREATE,
        ),
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            limits::OP_TENANT_LIMITS_GET,
        ),
        // S4.19 T3 user grant: a tenant user's per-namespace grants, read and changed (CP-019 decides the caller in the
        // writer scope: the tenant's root, or the user reading its own)
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            limits::user::OP_USER_LIMITS_GET,
        ),
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            limits::user::OP_USER_LIMITS_UPDATE,
        ),
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            limits::OP_NAMESPACE_LIMITS_GET,
        ),
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            limits::OP_NAMESPACE_LIMITS_UPDATE,
        ),
        // S4.19 T3: the owner-only bucket ownership transfer within one namespace (purpose 40)
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            bucket_ownership::OP_BUCKET_OWNERSHIP_TRANSFER,
        ),
        // S4.19 slice (c): the namespace usage read (SEAM-21 owner ruling (B), 14 November 2026)
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            limits::OP_NAMESPACE_USAGE_GET,
        ),
        // ... and the tenant's, the sum of its namespaces' (condition 4)
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            limits::OP_TENANT_USAGE_GET,
        ),
        // S4.19 task 1: the tenant root's own tenant, get and list (read-only, owner-checked by CP-019 under the tenant
        // limits read's scope; nv-stx5's yes of 18 November 2026)
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            tenants::OP_TENANTS_GET,
        ),
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            tenants::OP_TENANTS_LIST,
        ),
        // S4.19 task 1 slice 5: a system caller's tenant get and list (read-only, under the SystemInventoryRead scope,
        // purpose 44; the system-role decision is the agent's evaluate before it dispatches)
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            system_tenants::OP_SYSTEM_TENANTS_GET,
        ),
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            system_tenants::OP_SYSTEM_TENANTS_LIST,
        ),
        // S4.19 task 1 slice 6: a system caller's namespace list of one tenant and namespace get (read-only, under the
        // SystemInventoryRead scope, purpose 44 reused; the system-role decision is the agent's evaluate before it
        // dispatches)
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            system_namespaces::OP_SYSTEM_TENANT_NAMESPACES_LIST,
        ),
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            system_namespaces::OP_SYSTEM_NAMESPACES_GET,
        ),
        // S4.19 task 1 slice 3: the tenant root's own tenant's users, get and list (read-only, owner-checked by CP-019
        // under the read-only TenantInventoryRead scope, purpose 42; nv-stx5's yes of 18 November 2026)
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            tenant_users::OP_TENANT_USERS_GET,
        ),
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            tenant_users::OP_TENANT_USERS_LIST,
        ),
        // S4.19 task 1 slice 4: the tenant root's own tenant's namespaces, list and get (read-only: CP-019's owner check
        // under the limits reads' LimitsAdmin scope, then the verified catalog; nv-stx5's yes of 18 November 2026)
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            tenant_namespaces::OP_TENANT_NAMESPACES_LIST,
        ),
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            tenant_namespaces::OP_NAMESPACES_GET,
        ),
        // S4.19 task 1 slice 2: a namespace's buckets, get and list (read-only, owner-checked by CP-019 under the
        // namespace usage read's scope; nv-stx5's yes of 18 November 2026)
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            namespace_buckets::OP_NAMESPACE_BUCKETS_GET,
        ),
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            namespace_buckets::OP_NAMESPACE_BUCKETS_LIST,
        ),
        // S5.8 slice 1 part E: one ingress group's read (nv-stx5's SEAM-03 ruling of 15 November 2026, item 3; the
        // kernel mints its grant for CP-023 only)
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            ingress_groups::OP_INGRESS_GROUP_GET,
        ),
        // q143 PR 3: one bucket's "requires whole SHA-256" read and change (the SEAM-03 owners' conditions, purpose 36;
        // owner-only, decided by CP-019's owner check)
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            bucket_integrity::OP_BUCKET_INTEGRITY_GET,
        ),
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            bucket_integrity::OP_BUCKET_INTEGRITY_UPDATE,
        ),
        // S5.8 slice 2 part E: one ingress group's write (nv-stx5's SEAM-03 rulings (A)-(D); the kernel mints its
        // evaluate read grant and its write grant for CP-023 only)
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            ingress_groups::put::OP_INGRESS_GROUP_PUT,
        ),
        // (SEAM-06 §3.15.5) the trusted-time policy's read and change (nv-stx5's SEAM-03 ruling of 20 November 2026; the
        // kernel mints the change's evaluate read grant and its write grant for CP-023 only)
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            time_policy::OP_TIME_POLICY_GET,
        ),
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            time_policy::OP_TIME_POLICY_PUT,
        ),
        // S3.6 slice 2 (EN-D2-07; nv-stx's SEAM-03 rulings Q1 (b) and Q3, nv-stx7's SEAM-14 rulings, 20 November 2026):
        // a tenant user's create with its first S3 key; the kernel mints its evaluate read grant and its create grant for
        // CP-023 only
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            tenant_user::OP_TENANT_USER_CREATE,
        ),
        // S3.6 slice 3 (nv-stx's SEAM-03 rulings Q1 and Q2', nv-stx7's SEAM-14 rulings Q1-Q5, 20 November 2026): one more
        // S3 key of an existing tenant user; the kernel mints its evaluate read grant and its add grant for CP-023 only
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            tenant_user_credential::OP_TENANT_USER_CREDENTIAL_CREATE,
        ),
        // S3.6 slice 4 (nv-stx's SEAM-03 rulings 14a and 14d, nv-stx7's SEAM-14 rulings 14b, 20 November 2026): the revoke
        // of one S3 key of a tenant user; the kernel mints its evaluate read grant and its revoke grant for CP-023 only
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            tenant_user_credential_revoke::OP_TENANT_USER_CREDENTIAL_REVOKE,
        ),
        // S4.10 P2 (b) (nv-stx7's SEAM-14 condition M2, the XO's purpose 62): the super administrator's credential reset
        // issue of a tenant user; the kernel mints its issue grant for CP-023 only
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            credential_reset_issue::OP_CREDENTIAL_RESET_ISSUE,
        ),
        // S6.23 M9-2 (nv-stx3's rulings R17-R21, 16 November 2026): the cluster membership read and a node's declare
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            membership::OP_MEMBERSHIP_GET,
        ),
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            membership::OP_MEMBERSHIP_DECLARE,
        ),
        // S6.23 M9-2b (nv-stx3's R28, 16 November 2026): a node's drain and remove
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            membership::OP_MEMBERSHIP_DRAIN,
        ),
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            membership::OP_MEMBERSHIP_REMOVE,
        ),
        // S4.20 P1b-1 (nv-stx6's (2)-(3), nv-stx5's A1-A3, B1-B6): the generic provider operations; which consumer and
        // which families are the provider's is `provider_records`' static tables, then the kernel's mint
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            provider_records::OP_CONSUMER_READ,
        ),
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            provider_records::OP_CONSUMER_ACK,
        ),
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            provider_records::OP_RECORDS_COMMIT,
        ),
        // S4.20 P1b-2a (nv-stx5's C1-C3, nv-stx6's (A)): the served namespaces of cp-023's pinned consumer, from the
        // start's registration only (no store read)
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            provider_records::OP_CONSUMER_NAMESPACES,
        ),
        // S4.20 P1b-3a (nv-stx5's C1-C6): cp-023's reads of its own rows; which families is `provider_records::READS`,
        // by (provider, caller), then the kernel's purpose-50 mint
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            provider_records::OP_RECORDS_READ,
        ),
        // S4.20 P4b2: the reconciliation create's mapped ADM levels; inside that one route only (the handler checks the
        // relay's route operation), purpose 9 from the kernel's purpose-50 grant
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            provider_records::OP_METERING_LEVELS,
        ),
        // S3.9 slice 5 (SEAM-17 yes of nv-stx and nv-stx3, 18 November 2026): a namespace's job request; a dev-gate
        // build only (the kernel's read acceptance)
        #[cfg(all(feature = "dev-gate", feature = "data-path"))]
        (
            HOST_METHOD_METADATA_DISPATCH,
            CP_023,
            job_request::OP_JOB_CREATE,
        ),
        // (S4.18 T5-1) the owner's export open and its state read, relayed by CP-005 only, each inside its own route
        // (`dispatch::BOUND_INNER_OPERATIONS`)
        (
            HOST_METHOD_METADATA_DISPATCH,
            backups::CP_005,
            dispatch::OPERATION_BACKUP_EXPORT,
        ),
        (
            HOST_METHOD_METADATA_DISPATCH,
            backups::CP_005,
            dispatch::OPERATION_BACKUP_EXPORT_GET,
        ),
    ];
    // test-clock slice (a) (nv-stx3's SCC-op ruling, 19 November 2026): the local agent's production re-entry inspects
    // and discards a development test clock's TimeFrontier; the only operation served to the agent's own dispatches
    // test-clock slice (c) (nv-stx3's ruling (ii), 20 November 2026): the agent's development test-clock script set,
    // read and clear
    const HOST: &[&str] = &[
        test_clock_frontier::OP_TEST_CLOCK_FRONTIER,
        test_clock_script::OP_TEST_CLOCK_SCRIPT,
    ];
    match origin {
        Origin::Host => HOST.contains(&operation),
        Origin::Provider { code, provider, .. } => PROVIDER
            .iter()
            .any(|(c, p, op)| c == code && p == provider && *op == operation),
    }
}

/// The handler behind the checks: CP-019's answer to one admitted request.
pub(crate) trait MetadataHandler: Send + Sync {
    /// Answers `request`, already checked and allowlisted for `origin`.
    fn handle(&self, origin: &Origin, request: &DispatchRequest) -> DispatchResponse;

    /// (S4.20 P4a) [`Self::handle`] with the outer route operation the agent's relay named in the origin
    /// (`scc::route_operation_of`; `None` outside a route dispatch). A handler that does not need it answers as
    /// [`Self::handle`].
    fn handle_routed(
        &self,
        origin: &Origin,
        _route: Option<&str>,
        request: &DispatchRequest,
    ) -> DispatchResponse {
        self.handle(origin, request)
    }
}

/// What this launch says in `HelloAck`.
pub(crate) struct SccLaunch {
    token: InstanceToken,
    digest: [u8; ARTIFACT_DIGEST_LEN],
    /// S4.13 slice 1: the accelerator capability answer decided once at start (`crate::capability`); a launch built
    /// without one holds no definite answer, so a `CapabilityQuery` closes the session (never an absent answer).
    capability: Arc<crate::capability::Held>,
}

impl std::fmt::Debug for SccLaunch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // SEAM-17 INV-MGT-13: (SEAM-19 §3.7) the instance token is never printed
        f.debug_struct("SccLaunch").finish_non_exhaustive()
    }
}

// SEAM-18 INV-TEL-07: holds the per-launch instance token
impl nv_stx_telemetry::scope::NeverEmit for SccLaunch {}

impl SccLaunch {
    /// The launch from its token and loaded-artifact digest.
    pub(crate) fn new(token: InstanceToken, digest: [u8; ARTIFACT_DIGEST_LEN]) -> Self {
        Self {
            token,
            digest,
            capability: Arc::new(crate::capability::Held::Unavailable),
        }
    }

    /// The launch answering `CapabilityQuery` from `held`, the answer decided at start (S4.13 slice 1).
    pub(crate) fn with_capability(mut self, held: Arc<crate::capability::Held>) -> Self {
        self.capability = held;
        self
    }

    /// This process's launch: the token from `NVSTX_INSTANCE_TOKEN` and the interim digest of this executable.
    ///
    /// # Errors
    /// The variable is absent or malformed, or the executable cannot be read.
    pub(crate) fn from_process() -> Result<Self, String> {
        let token = InstanceToken::from_env(std::env::var_os(INSTANCE_TOKEN_ENV).as_deref())
            .map_err(|e| format!("{INSTANCE_TOKEN_ENV}: {e}"))?;
        let exe = std::env::current_exe().map_err(|e| format!("this executable: {e}"))?;
        let mut f = File::open(&exe).map_err(|e| format!("{}: {e}", exe.display()))?;
        let mut ctx = Context::new(&SHA256);
        let mut buf = vec![0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let n = match f.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("{}: {e}", exe.display())),
            };
            total = total.saturating_add(n as u64);
            if total > EXE_MAX {
                return Err(format!("{}: larger than {EXE_MAX} bytes", exe.display()));
            }
            ctx.update(buf.get(..n).unwrap_or_default());
        }
        let mut digest = [0u8; ARTIFACT_DIGEST_LEN];
        digest.copy_from_slice(ctx.finish().as_ref());
        Ok(Self::new(token, digest))
    }

    fn hello_ack(&self) -> HelloAck {
        HelloAck {
            protocol_major: SCC_PROTOCOL_MAJOR,
            protocol_minor: SCC_PROTOCOL_MINOR,
            role: Role::Storage as i32,
            pid: std::process::id(),
            instance_token: self.token.wire_bytes().to_vec(),
            loaded_artifact_digest: self.digest.to_vec(),
            release_version: env!("CARGO_PKG_VERSION").to_owned(),
            // (S1.18 step 4) the Authorization role answers `internal.auz.session_resolve` (`scc_session`)
            capabilities: capabilities(),
        }
    }
}

/// What this build offers in `HelloAck.capabilities`: `mgmt-handler.v1:metadata` and `:authorization`,
/// `capability-report.v1` in every build (S4.13 slice 1: a generic build answers the explicit absent report), and
/// `dev.faults.v1` only in a `dev-failpoints` build (the SEAM-17/19 owner's ruling of 13 November 2026, condition 2: a
/// build without it never offers the capability).
fn capabilities() -> Vec<String> {
    #[cfg(feature = "dev-failpoints")]
    {
        vec![
            HandlerRole::Metadata.capability(),
            HandlerRole::Authorization.capability(),
            scc::CAP_CAPABILITY_REPORT_V1.to_owned(),
            scc::CAP_DEV_FAULTS_V1.to_owned(),
        ]
    }
    #[cfg(not(feature = "dev-failpoints"))]
    {
        vec![
            HandlerRole::Metadata.capability(),
            HandlerRole::Authorization.capability(),
            scc::CAP_CAPABILITY_REPORT_V1.to_owned(),
        ]
    }
}

/// What a session does after one packet.
#[derive(Debug, PartialEq)]
pub(crate) enum Next {
    /// Send these packets (possibly none) and read on.
    Answer(Vec<ScBody>),
    /// Close the connection unanswered.
    Close(&'static str),
}

/// One agent session's state (module docs "Session"): no I/O, so the tests drive it packet by packet.
pub(crate) struct Session<'a, H: MetadataHandler + ?Sized> {
    launch: &'a SccLaunch,
    handler: &'a H,
    opened: bool,
    parts: DispatchAssembler,
    /// S2.13 PR-3: the SCC-armed failpoint registry (the process's; a test may hand its own).
    #[cfg(feature = "dev-failpoints")]
    faults: Arc<crate::exec::failpoint::DevFaults>,
    /// (S1.6 task 5) The read-only discovery behind `StorageDiscoveryQuery`; `None` answers an error report.
    discover: Option<&'a dyn crate::pools::Discover>,
}

impl<'a, H: MetadataHandler + ?Sized> Session<'a, H> {
    pub(crate) fn new(launch: &'a SccLaunch, handler: &'a H) -> Self {
        Self {
            launch,
            handler,
            opened: false,
            parts: DispatchAssembler::new(dispatch::MAX_REQUEST_ENCODED_BYTES),
            #[cfg(feature = "dev-failpoints")]
            faults: crate::exec::failpoint::DevFaults::process(),
            discover: None,
        }
    }

    /// The session over `faults` instead of the process's registry (tests).
    #[cfg(all(test, feature = "dev-failpoints"))]
    pub(crate) fn with_faults(mut self, faults: Arc<crate::exec::failpoint::DevFaults>) -> Self {
        self.faults = faults;
        self
    }

    /// The session answering `StorageDiscoveryQuery` from `discover` (S1.6 task 5).
    pub(crate) fn with_discovery(
        mut self,
        discover: Option<&'a dyn crate::pools::Discover>,
    ) -> Self {
        self.discover = discover;
        self
    }

    /// One `StorageDiscoveryQuery` (S1.6 task 5; SEAM-17 §3.21.1): a `request_id` of 0 closes the session; otherwise one
    /// read-only discovery pass answered by one report (`crate::scc_discovery`). It runs on this connection's thread,
    /// as a dispatch does: the agent serves one exchange at a time on its session and bounds its own wait.
    fn discovery(&self, request_id: u64) -> Next {
        if request_id == 0 {
            return Next::Close("a StorageDiscoveryQuery without a request_id");
        }
        let report = match self.discover {
            Some(d) => crate::scc_discovery::report(
                request_id,
                d.discover(),
                crate::product_start::synced_ms(),
            ),
            None => {
                tracing::warn!(
                    "storage discovery query: no discovery source; answered an error report"
                );
                StorageDiscoveryReport {
                    request_id,
                    error: err::ERR_UNSUPPORTED
                        .name()
                        .unwrap_or("ERR_INTERNAL")
                        .to_owned(),
                    ..StorageDiscoveryReport::default()
                }
            }
        };
        tracing::info!(
            entries = report.discoveries.len(),
            truncated = report.truncated,
            error = %report.error,
            "storage discovery query answered"
        );
        Next::Answer(vec![ScBody::StorageDiscoveryReport(report)])
    }

    /// Takes one received packet.
    pub(crate) fn on_packet(&mut self, packet: &[u8]) -> Next {
        let body = match scc::decode_packet(packet) {
            Ok(b) => b,
            // the SEAM-17/19 owner's ruling, condition 2: a body this build does not know (an unknown tag; a build
            // without dev-failpoints sees FaultArm and FaultDisarm so) on an open session is answered with a typed
            // refusal, changes nothing and leaves the session open: never a silent no-op
            Err(scc::SccRefusal::EmptyEnvelope) if self.opened => {
                tracing::warn!(
                    "SCC message of a kind this build does not know refused (ERR_UNSUPPORTED)"
                );
                return Next::Answer(vec![ScBody::FaultResult(scc::FaultResult::refused(
                    Vec::new(),
                    unsupported_name(),
                ))]);
            }
            Err(e) => {
                tracing::warn!(refusal = %e, "SCC packet refused; supervisor connection closed");
                return Next::Close("undecodable packet");
            }
        };
        match (self.opened, body) {
            (false, ScBody::Hello(h)) => match scc::check_hello(&h) {
                Ok(()) => {
                    self.opened = true;
                    Next::Answer(vec![ScBody::HelloAck(self.launch.hello_ack())])
                }
                Err(e) => {
                    tracing::warn!(refusal = %e, "SCC Hello refused");
                    Next::Close("Hello refused")
                }
            },
            (false, _) => Next::Close("an SCC session must open with Hello"),
            (true, ScBody::Hello(_)) => Next::Close("a second Hello"),
            (true, ScBody::ProductDispatch(d)) => {
                // every part repeats part 0's role and origin (§3.2.1 rule 1; the owners' ruling)
                let mut header = d.role.clone().into_bytes();
                header.push(0);
                if let Some(o) = &d.origin {
                    header.extend(o.encode_to_vec());
                }
                match self
                    .parts
                    .push(&d.request_id, &header, d.part, d.last, &d.fragment)
                {
                    Ok(None) => Next::Answer(Vec::new()),
                    Ok(Some(a)) => self.dispatch(&d.role, d.origin.as_ref(), a),
                    Err(Refused {
                        request_id: None,
                        reason,
                    }) => {
                        tracing::warn!(refusal = %reason, "SCC dispatch part dropped: no request to answer");
                        Next::Answer(Vec::new())
                    }
                    Err(Refused {
                        request_id: Some(id),
                        reason,
                    }) => {
                        tracing::warn!(refusal = %reason, "SCC dispatch refused");
                        self.refuse(&id, part_code(reason))
                    }
                }
            }
            // S2.13 PR-3 (dev-failpoints only): the agent decided; storage re-checks the form and its own compiled set
            #[cfg(feature = "dev-failpoints")]
            (true, ScBody::FaultArm(a)) => Next::Answer(vec![ScBody::FaultResult(
                self.faults.arm(&a, std::time::Instant::now()),
            )]),
            #[cfg(feature = "dev-failpoints")]
            (true, ScBody::FaultDisarm(d)) => Next::Answer(vec![ScBody::FaultResult(
                self.faults.disarm(&d, std::time::Instant::now()),
            )]),
            // S4.13 slice 1 (R32a rule 1): answered from what is held, never a fresh discovery; no definite answer held
            // (a configured source failed) sends nothing and closes, so the agent answers 503, never absent (rule 2)
            (true, ScBody::CapabilityQuery(_)) => match self.launch.capability.answer() {
                Some(r) => Next::Answer(vec![ScBody::CapabilityReport(r)]),
                None => {
                    tracing::warn!(
                        "SCC CapabilityQuery: no capability report held (discovery unavailable); session closed unanswered"
                    );
                    Next::Close("no capability report held")
                }
            },
            (true, ScBody::StorageDiscoveryQuery(q)) => self.discovery(q.request_id),
            (true, _) => Next::Close("a message the role does not accept"),
        }
    }

    /// The checks before the handler (module docs "Before any handler"), then the handler.
    fn dispatch(&self, role: &str, origin: Option<&scc::DispatchOrigin>, a: Assembled) -> Next {
        // (S4.20 P4a) the outer route operation the agent's relay named, read before the origin is checked
        let route = scc::route_operation_of(origin).map(str::to_owned);
        let origin = match scc::check_origin(origin) {
            Ok(o) => o,
            Err(e) => {
                tracing::warn!(refusal = %e, "SCC dispatch refused before any handler");
                return self.refuse(&a.request_id, err::ERR_MALFORMED_MESSAGE);
            }
        };
        let (code, provider, digest) = shown(&origin);
        let handler_role = match HandlerRole::from_wire(role) {
            Some(r @ (HandlerRole::Metadata | HandlerRole::Authorization)) => r,
            _ => {
                tracing::warn!(
                    role,
                    origin_code = code,
                    provider,
                    "SCC dispatch refused: a role storage does not answer"
                );
                return self.refuse(&a.request_id, err::ERR_MALFORMED_MESSAGE);
            }
        };
        let request = match dispatch::decode_request(&a.encoded) {
            Ok(r) => r,
            Err(e) => {
                // SEAM-17 INV-MGT-42: (nv-stx3's ruling) a Param bound breached at this inner hop is an agent defect:
                // the field and the bound's name, never a value, and the malformed answer (no 422 here)
                if matches!(e, DispatchRefusal::PathParams)
                    && let Ok(raw) =
                        <DispatchRequest as prost::Message>::decode(a.encoded.as_slice())
                    && let Err(b) = dispatch::params_breach(&raw.path_params, &raw.query)
                {
                    tracing::warn!(
                        field = b.field.path(),
                        bound = b.bound,
                        origin_code = code,
                        provider,
                        "dispatch Param bounds breached (an agent defect); refused as malformed"
                    );
                    return self.refuse(&a.request_id, err::ERR_MALFORMED_MESSAGE);
                }
                tracing::warn!(refusal = %e, origin_code = code, provider, "SCC dispatch body refused");
                let c = match e {
                    DispatchRefusal::Oversize { .. } | DispatchRefusal::BodyTooLarge => {
                        err::ERR_LIMIT_EXCEEDED
                    }
                    _ => err::ERR_MALFORMED_MESSAGE,
                };
                return self.refuse(&a.request_id, c);
            }
        };
        // the forward keeps the caller's request_id (nv-stx3's condition, the owners' ruling); a mismatch is refused
        if request.request_id.as_slice() != a.request_id.as_slice() {
            tracing::warn!(
                origin_code = code,
                provider,
                "SCC dispatch refused: request_id differs from the part's"
            );
            return self.refuse(&a.request_id, err::ERR_MALFORMED_MESSAGE);
        }
        // (S1.18 step 4; S4.21) the Authorization role serves `internal.auz.session_resolve` and `internal.auz.evaluate`
        // alone; any other operation of the
        // role is unsupported, never a silent no-op, whatever its origin
        if handler_role == HandlerRole::Authorization
            && !crate::scc_session::served(&request.operation)
        {
            tracing::warn!(
                operation = %request.operation,
                origin_code = code,
                provider,
                "SCC dispatch refused: an authorization operation storage does not serve"
            );
            return self.refuse(&a.request_id, err::ERR_UNSUPPORTED);
        }
        // each role's allowlist names its own operations only, so an operation never crosses roles
        let admitted = match handler_role {
            HandlerRole::Authorization => crate::scc_session::allowed(&origin, &request.operation),
            _ => allowed(&origin, &request.operation),
        };
        if !admitted {
            tracing::warn!(
                operation = %request.operation,
                origin_code = code,
                provider,
                release_digest = %digest,
                "SCC dispatch refused: the origin's allowlist does not name the operation"
            );
            return self.refuse(&a.request_id, auz::AUZ_DENIED);
        }
        tracing::info!(
            operation = %request.operation,
            origin_code = code,
            provider,
            release_digest = %digest,
            "SCC dispatch admitted"
        );
        let answer = self
            .handler
            .handle_routed(&origin, route.as_deref(), &request);
        Next::Answer(split_dispatch_result(
            &a.request_id,
            &answer.encode_to_vec(),
        ))
    }

    fn refuse(&self, id: &[u8; 16], code: ErrorCode) -> Next {
        match dispatch::problem_response(code, id) {
            Some(r) => Next::Answer(split_dispatch_result(id, &r.encode_to_vec())),
            None => Next::Close("a refusal that renders no problem document"),
        }
    }
}

/// `ERR_UNSUPPORTED`'s SEAM-20 name, for the typed refusal of an unknown body.
fn unsupported_name() -> &'static str {
    nv_stx_errors::registry::lookup(err::ERR_UNSUPPORTED).map_or("ERR_UNSUPPORTED", |e| e.name())
}

/// The registered code answering a refused part (§3.2.1: limits are `limit_exceeded`, too many open
/// `provider_unavailable`, the rest protocol violations).
fn part_code(reason: PartRefusal) -> ErrorCode {
    match reason {
        PartRefusal::TooLarge { .. } => err::ERR_LIMIT_EXCEEDED,
        PartRefusal::TooManyOpen => err::ERR_PROVIDER_UNAVAILABLE,
        _ => err::ERR_MALFORMED_MESSAGE,
    }
}

/// An origin's log fields: code (0 for the host), provider (`host`) and digest (hex; empty for the host).
fn shown(origin: &Origin) -> (u32, &str, String) {
    match origin {
        Origin::Host => (0, "host", String::new()),
        Origin::Provider {
            code,
            provider,
            release_digest,
        } => (
            *code,
            provider.as_str(),
            release_digest.iter().map(|b| format!("{b:02x}")).collect(),
        ),
    }
}

/// The bound supervisor socket, the agent's uid and the connections being served.
pub(crate) struct Endpoint {
    listener: UnixSeqpacketListener,
    agent_uid: u32,
    ids: ProcessIds,
    launch: SccLaunch,
    serving: AtomicUsize,
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Endpoint")
            .field("path", &self.listener.path())
            .field("agent_uid", &self.agent_uid)
            .finish_non_exhaustive()
    }
}

/// Binds the supervisor socket under `runtime` (module docs "Socket") for `launch`; `agent_uid` and `agent_gid` are
/// the agent account's.
///
/// # Errors
/// The registry row is missing, or the `Binder` refuses (a directory, mode, group or socket refusal: exit 78).
pub(crate) fn bind(
    runtime: &Path,
    agent_uid: u32,
    agent_gid: u32,
    launch: SccLaunch,
) -> Result<Endpoint, String> {
    let ids = proc_ids::current().map_err(|e| format!("uid view: {e:?}"))?;
    let spec = registry::listener(SUPERVISOR_ROW).ok_or("listener 0x0005 is not registered")?;
    let template = spec
        .default_socket
        .ok_or("listener 0x0005 has no socket path")?;
    let listener = bind_unix_seqpacket(
        spec,
        &BindPlan::Unix { path: template },
        runtime,
        Some(agent_gid),
        ServiceRole::Storage,
    )
    .map_err(|e| format!("bind the storage supervisor socket: {e:?}"))?;
    tracing::info!(path = %listener.path().display(), agent_uid, "storage supervisor socket bound (SCC metadata dispatch)");
    Ok(Endpoint {
        listener,
        agent_uid,
        ids,
        launch,
        serving: AtomicUsize::new(0),
    })
}

/// Serves one accepted connection until it closes (module docs "Peer", "Packets").
fn serve_agent<H: MetadataHandler + ?Sized>(
    ep: &Endpoint,
    handler: &H,
    discover: Option<&dyn crate::pools::Discover>,
    conn: &UnixSeqpacketConn,
    peer_uid: u32,
) -> Result<u32, String> {
    if let Err(why) = proc_ids::peer_uid_allowed(peer_uid, &[ep.agent_uid], ep.ids) {
        tracing::warn!(peer_uid, refusal = %why, "supervisor socket peer refused");
        return Err(format!("peer refused: {why}"));
    }
    let mut session = Session::new(&ep.launch, handler).with_discovery(discover);
    let mut buf = vec![0u8; MAX_PACKET_BYTES];
    let mut packets = 0u32;
    loop {
        let n = match conn.recv(&mut buf) {
            Ok(0) => return Ok(packets),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("recv: {e}")),
        };
        packets = packets.saturating_add(1);
        match session.on_packet(buf.get(..n).unwrap_or_default()) {
            Next::Close(why) => return Err(why.to_owned()),
            Next::Answer(out) => {
                for body in out {
                    let bytes = scc::encode_packet(body).map_err(|e| format!("encode: {e}"))?;
                    conn.send(&bytes).map_err(|e| format!("send: {e}"))?;
                }
            }
        }
    }
}

/// Accepts agent connections for ever, one thread each, at most [`MAX_AGENT_CONNECTIONS`] at once.
pub(crate) fn accept_loop<H: MetadataHandler + 'static>(
    ep: &Arc<Endpoint>,
    handler: &Arc<H>,
    discover: Option<&Arc<dyn crate::pools::Discover>>,
) {
    loop {
        let (conn, cred) = match ep.listener.accept() {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = ?e, "supervisor accept failed");
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        let peer_uid = cred.uid();
        if ep.serving.fetch_add(1, Ordering::AcqRel) >= MAX_AGENT_CONNECTIONS {
            ep.serving.fetch_sub(1, Ordering::AcqRel);
            tracing::warn!(peer_uid, "supervisor socket busy: connection closed unread");
            continue;
        }
        let (ep2, h, d) = (Arc::clone(ep), Arc::clone(handler), discover.cloned());
        let spawned = std::thread::Builder::new()
            .name("storage-scc".to_owned())
            .spawn(move || {
                match serve_agent(&ep2, &*h, d.as_deref(), &conn, peer_uid) {
                    Ok(packets) => tracing::debug!(packets, "supervisor connection ended"),
                    Err(e) => tracing::warn!(error = %e, "supervisor connection closed"),
                }
                ep2.serving.fetch_sub(1, Ordering::AcqRel);
            });
        if let Err(e) = spawned {
            ep.serving.fetch_sub(1, Ordering::AcqRel);
            tracing::error!(error = %e, "supervisor connection thread could not start");
        }
    }
}

/// The longest a forwarded profile update may take, whatever deadline the dispatch carries: the kernel's own cap on the
/// grant, applied here too so a longer budget is never even converted.
const MAX_UPDATE: Duration = nv_stx_kernel::authority::NAMESPACE_PROFILE_GRANT_MAX;

/// The grant one update runs under (nv-stx5's conditions 1-3): the dispatch's deadline, judged on a synchronised kernel
/// clock, first; only then the live view (`live`, which reads CP-019) and the kernel's mint. An unsynchronised or
/// unreadable clock and a passed deadline are refused before any metadata read; an unknown namespace or another
/// tenant's is concealed.
///
/// # Errors
/// `ERR_DEPENDENCY_UNAVAILABLE` (clock, live view, admission feed or a stale admission), `ERR_DEADLINE_EXCEEDED`, or
/// `ERR_CONCEALED_NOT_FOUND`.
fn grant_for<L: nv_stx_kernel::authority::LiveAuthority>(
    scope: nv_stx_types::NamespaceScope,
    deadline_unix_ms: u64,
    clock: io::Result<nv_stx_kernel_clock::KernelClockReading>,
    live: impl FnOnce(nv_stx_types::NamespaceScope) -> Result<L, ErrorCode>,
    local: &nv_stx_kernel::authority::LocalService,
) -> Result<nv_stx_types::context::NamespaceProfileGrant, ErrorCode> {
    grant_for_op(
        nv_stx_types::context::NamespaceAdminOp::SecurityProfileUpdate,
        scope,
        deadline_unix_ms,
        clock,
        live,
        local,
    )
}

/// [`grant_for`] for the dispatch's allowlisted operation `op` (S4.7 slice 5): the grant carries it, and only that
/// operation's metadata scope can be built from it.
fn grant_for_op<L: nv_stx_kernel::authority::LiveAuthority>(
    op: nv_stx_types::context::NamespaceAdminOp,
    scope: nv_stx_types::NamespaceScope,
    deadline_unix_ms: u64,
    clock: io::Result<nv_stx_kernel_clock::KernelClockReading>,
    live: impl FnOnce(nv_stx_types::NamespaceScope) -> Result<L, ErrorCode>,
    local: &nv_stx_kernel::authority::LocalService,
) -> Result<nv_stx_types::context::NamespaceProfileGrant, ErrorCode> {
    let deadline = deadline_of(deadline_unix_ms, clock)?;
    let live = live(scope)?;
    // SEAM-03 INV-MD-02: the scope comes from the kernel's grant over the live view, never from the request alone
    match nv_stx_kernel::authority::mint_namespace_profile_grant(&live, local, scope, deadline, op)
    {
        Ok(g) => Ok(g),
        Err(nv_stx_types::DomainError::ScopeMismatch) => Err(err::ERR_CONCEALED_NOT_FOUND),
        Err(e) => {
            tracing::warn!(refusal = ?e, "SCC profile update: grant refused");
            Err(err::ERR_DEPENDENCY_UNAVAILABLE)
        }
    }
}

/// CP-019's answer to an admitted `metadata.namespace_security_profile.update` (nv-stx5's SEAM-03 ruling of 13
/// November 2026): the request's `target_chain` names exactly `[tenant, namespace]`; `If-Match` is required; the body
/// is the protobuf encoding of the `0xC0` record's `EncryptionDefaultBody`. The kernel mints the grant from this
/// instance's admission as it verifies now and the namespace's live values (present, of that tenant, `Active`), with
/// the dispatch's own deadline (at most [`MAX_UPDATE`]); the write runs under the grant's scope only
/// (`nv_stx_cp_019_tikv_metadata::namespace_profile`). An unknown namespace or another tenant's is refused before any
/// `0xC0` read, concealed (`ERR_CONCEALED_NOT_FOUND`).
pub(crate) struct ProductHandler {
    authority: crate::meta_serve::SharedAuthority,
    stand_ins: nv_stx_cp_019_tikv_metadata::catalog::ProductStandIns,
    own: Arc<crate::acceptor::OwnAdmission>,
    local: nv_stx_kernel::authority::LocalService,
    rt: tokio::runtime::Handle,
    /// This process's audit `boot_epoch` (the S1 spool's boot, >= 1); `None`: the spool did not open, and every update
    /// is refused before anything is read or written.
    boot_epoch: Option<u32>,
    /// Storage's time evaluator, fed by the product start's sampler (XO ruling TT-A1): `internal.auz.session_resolve`'s
    /// qualified time.
    time: crate::time_sampler::TimeHandle,
    /// The release staged on this node (a bed `dev-gate` build's `[dev_gate] release_digest`; S3.6 replaces it), or
    /// `None`: every binding create is refused `EXT_PROVIDER_MISSING` (no binding this build cannot enforce).
    staged_release: Option<[u8; 32]>,
    /// The staged release's admitted descriptor (`[dev_gate] descriptor`, slice 2), or `None`: the release is
    /// configless, its installations pin the all-zero schema digest and its bindings carry no settings.
    staged_descriptor: Option<Arc<descriptor::StagedDescriptor>>,
    /// (S2.7 3e) The plugin releases installed on this node ([`crate::releases`]), consulted when no `[dev_gate]`
    /// release is staged: a create names a release by digest, and only one whose tree is here is staged.
    releases: Option<Arc<dyn crate::releases::ReleaseStore>>,
    /// (S2.8) The runner of a release's declared `config.validate` callback (the binding resolver on a product start),
    /// or `None`: a binding create under such a release is refused `MGT_VALIDATION_UNAVAILABLE`.
    callback: Option<Arc<dyn descriptor::SettingsCallback>>,
    /// (S4.18 B4, F1) Storage's own development switch for a `DevelopmentLoopback` backup destination
    /// ([`backup_policy::BackupDevelopment`], read on every use); never a request field. Default: off.
    backup_development: backup_policy::BackupDevelopment,
    /// (S4.18 B3a) The exec server's repository read; `None` serves no `repository.get` (refused).
    #[cfg(feature = "backup-loopback")]
    repository: Option<Arc<dyn repository_get::RepositoryRead>>,
    /// (S4.18 B3a) The host's admitted authorization providers for the repository read's decision.
    #[cfg(feature = "backup-loopback")]
    authz: Option<nv_stx_cp_019_tikv_metadata::lb_adapter::AuthzProviders>,
    /// (S3.9 slice 5) The job request's switch, release and output grant; the default serves none
    /// (`ERR_FEATURE_DISABLED`).
    #[cfg(all(feature = "dev-gate", feature = "data-path"))]
    jobs: job_request::JobsPort,
    /// (S1.18 wiring) The payload digest of the bootstrap statement the product start verified
    /// (`product_start::Checked::digest`), the only source of `internal.auz.realm_confirm`'s realm ID; `None`: no
    /// statement, and every realm confirm is refused.
    statement_digest: Option<[u8; 32]>,
    /// (S4.20 P1b-2a) The namespaces this node serves now with `cp023.metering` registered by its start
    /// ([`consumer_register`]); none until the start hands them over.
    served: Arc<provider_records::ServedNamespaces>,
    /// (S4.19 T3) The exec host's effective metering switch ([`crate::exec::serve::ExecHost::metering`]); `None` (never
    /// handed over) or `Enabled` refuses every bucket ownership transfer (fail closed).
    metering: Option<nv_stx_kernel::resources::metering::Metering>,
    /// (S4.3 slices (a)+(b)) The exec server's key-rewrap step; `None` refuses every step `ERR_FEATURE_DISABLED`.
    rewrap: Option<Arc<dyn key_rewrap::KeyRewrap>>,
    /// (S4.18 T2-1d-3b) Where `metadata.backup.open` hands an opened ticket: the recovery session's attempts and its
    /// `BuildCheckpoint` (`None`: the ticket is opened and answered, and its lease ends it).
    backups: Option<Arc<dyn crate::recovery_host::runs::CheckpointStarter>>,
    /// (S4.14) The `KmsAdminAssertion` minter of `internal.auz.evaluate` (storage's `svc` leaf and data-KMS client);
    /// `None`: no assertion is minted, and an evaluate asking for one answers `UNAVAILABLE`.
    kms_minter: Option<Arc<crate::scc_session::kms_assertion::ProductMinter>>,
    /// (S4.2-D) The system root the SystemRoot `0x2D` record names for `statement_digest`, once read (positive answers
    /// only; `SessionResolveDeps::system_root`).
    system_root: crate::first_tenant::SystemRootCache,
    /// (S3.6 slice 2) The `s3-credential-seal` ring's sealer, set by the product start only while the ring holds an
    /// `Active` member; `None` refuses every tenant user create `AUZ_DEPENDENCY_UNAVAILABLE` before anything is minted.
    sealer: Option<Arc<dyn nv_stx_auth::s3cred::SecretSealer>>,
}

/// The live view one grant is minted under: this instance's admission as verified for this request (`None`: refused),
/// and the one namespace's values as CP-019 read them (`None`: unknown, another tenant's or not `Active`).
pub(crate) struct ProfileLive {
    local: nv_stx_kernel::authority::LocalService,
    admission: Option<nv_stx_types::context::AdmissionRef>,
    scope: nv_stx_types::NamespaceScope,
    namespace: Option<nv_stx_kernel::authority::LiveNamespace>,
}

impl nv_stx_kernel::authority::LiveAuthority for ProfileLive {
    fn admission(
        &self,
        service: &nv_stx_types::topology::ServiceInstanceRef,
    ) -> Option<nv_stx_types::context::AdmissionRef> {
        // SEAM-13 INV-ID-09: this request's own probe, never the instance's echoed admission
        (*service == self.local.issuer)
            .then_some(self.admission)
            .flatten()
    }
    fn namespace(
        &self,
        scope: &nv_stx_types::NamespaceScope,
    ) -> Option<nv_stx_kernel::authority::LiveNamespace> {
        (*scope == self.scope).then_some(self.namespace).flatten()
    }
    fn endpoint(
        &self,
        _: &nv_stx_types::NamespaceScope,
        _: nv_stx_types::id::EndpointId,
    ) -> Option<nv_stx_types::generation::EndpointGeneration> {
        None
    }
    fn bucket(
        &self,
        _: &nv_stx_types::NamespaceScope,
        _: nv_stx_types::id::BucketId,
    ) -> Option<nv_stx_types::context::BucketContext> {
        None
    }
}

/// The `[tenant, namespace]` a request's `target_chain` names, or `None` for any other chain.
fn chain_scope(chain: &[dispatch::ScopeRef]) -> Option<nv_stx_types::NamespaceScope> {
    use nv_stx_mgmt_api::dispatch::ScopeKind;
    let [t, n] = chain else { return None };
    let id = |s: &dispatch::ScopeRef| <[u8; 16]>::try_from(s.id.as_slice()).ok();
    if t.kind != ScopeKind::Tenant as i32 || n.kind != ScopeKind::Namespace as i32 {
        return None;
    }
    Some(nv_stx_types::NamespaceScope {
        tenant: nv_stx_types::id::TenantId::from_bytes(id(t)?).ok()?,
        namespace: nv_stx_types::id::NamespaceId::from_bytes(id(n)?).ok()?,
    })
}

/// The dispatch's deadline as a monotonic one, at most [`MAX_UPDATE`] away, read against the kernel clock.
///
/// # Errors
/// `ERR_DEPENDENCY_UNAVAILABLE` when the kernel clock is unreadable or not synchronised (a deadline is never judged on
/// an undisciplined clock); `ERR_DEADLINE_EXCEEDED` once the deadline has passed.
fn deadline_of(
    deadline_unix_ms: u64,
    clock: std::io::Result<nv_stx_kernel_clock::KernelClockReading>,
) -> Result<nv_stx_errors::Deadline, ErrorCode> {
    let reading = clock
        .ok()
        .filter(nv_stx_kernel_clock::KernelClockReading::synchronised)
        .ok_or(err::ERR_DEPENDENCY_UNAVAILABLE)?;
    let now_ms = reading.realtime_ns.div_euclid(1_000_000);
    let left = i128::from(deadline_unix_ms).saturating_sub(now_ms);
    if left <= 0 {
        return Err(err::ERR_DEADLINE_EXCEEDED);
    }
    let left = Duration::from_millis(u64::try_from(left).unwrap_or(u64::MAX)).min(MAX_UPDATE);
    Ok(nv_stx_errors::Deadline::after(
        std::time::Instant::now(),
        left,
    ))
}

/// The route's registry operation (SEAM-17), recorded in the idempotency record and the audit details.
const PROFILE_OPERATION: &str = "namespaces.security_profile.update";

/// The route's registry `audit_code` (SEAM-17; the event's `action`).
const PROFILE_ACTION: u32 = 93;

/// The dispatch's attribution and replay binding (SEAM-17 §3.2.1 fields 4 and 9), as the agent filled them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Caller {
    principal: nv_stx_types::id::PrincipalId,
    fingerprint: [u8; 8],
    digest: [u8; 32],
    /// SEAM-17 field 9.3, the agent's SEAM-18 `idempotency_digest`: copied into the audit event only, never a
    /// deduplication key or an authority input (nv-stx3's and nv-stx's rulings of 13 November 2026).
    actor_key_digest: Option<[u8; 32]>,
    /// SEAM-17 field 14: the Principal `0x04` state generation the agent verified the cluster session at; CP-019's
    /// owner check requires the row to be at exactly this generation (KMS 2e (ii-a2), nv-stx5's ruling D).
    principal_state_generation: u64,
}

/// The request's [`Caller`], or `None` when field 4, 9 or 14 is absent or breaks a rule (a principal that is not a
/// SEAM-02 `PrincipalContext`, a fingerprint other than 8 bytes, a digest other than 32 bytes or all zero, an
/// `actor_key_digest` present but not 32 bytes, a principal state generation of 0).
fn caller_of(request: &DispatchRequest) -> Option<Caller> {
    let principal = request.principal.as_ref()?.to_domain()?.principal;
    let binding = request.idempotency.as_ref()?;
    let fingerprint = binding.fingerprint()?;
    let digest = <[u8; 32]>::try_from(binding.binding_digest.as_slice()).ok()?;
    if !binding.actor_key_digest_ok() {
        return None;
    }
    // SEAM-14 INV-AUZ-62: 0 is "absent"; without the session's generation the owner check cannot run (ruling D)
    if request.principal_state_generation == 0 {
        return None;
    }
    Some(Caller {
        principal,
        fingerprint,
        digest,
        actor_key_digest: binding.actor_key_digest(),
        principal_state_generation: request.principal_state_generation,
    })
}

/// A profile update's request, checked before anything is granted, read or written.
struct UpdateInput {
    scope: nv_stx_types::NamespaceScope,
    caller: Caller,
    if_match: u64,
    body: nv_stx_metadata::records::namespace_security_profile::DefaultsUpdate,
}

/// (S4.8 task 3; owner rulings R1 of nv-stx, SEAM-02, and nv-stx6, SEAM-16, 19 November 2026) Whether this build may
/// write `body`'s compression default: none named, or `none`, always; a selected codec only when this build links
/// CP-010 (`linked`, feature `provider-cp-010`, an rlib until OD-EXT-03) and the selection is the built-in one
/// (CP-019's `admit_compression`, which its writer runs again). A refusal comes before the grant, so nothing is read or
/// written.
///
/// # Errors
/// `EXT_PROVIDER_MISSING` for a selected codec in a build without CP-010 or of another provider release;
/// `ERR_UNSUPPORTED` for another codec of the built-in release; `ERR_MALFORMED_MESSAGE` for a default its rules refuse.
pub(crate) fn admit_compression(
    body: &nv_stx_metadata::records::namespace_security_profile::DefaultsUpdate,
    linked: bool,
) -> Result<(), ErrorCode> {
    let Some(c) = &body.compression else {
        return Ok(());
    };
    let selection = c.selection().map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
    if matches!(selection, nv_stx_types::profile::Selection::None) {
        return Ok(());
    }
    // SEAM-02 INV-DM-16: a selected provider this build does not link is refused, never written as if it were
    if !linked {
        tracing::info!("profile update refused: this build does not link the compression provider");
        return Err(nv_stx_errors::ext::EXT_PROVIDER_MISSING);
    }
    nv_stx_cp_019_tikv_metadata::namespace_profile::admit_compression(&selection)
        .map_err(|e| e.code())
}

/// (S4.9 slice 1; mirrors [`admit_compression`]) Whether this build may write `body`'s dedup default: none named, or
/// `none`, always; a selected pipeline only when this build links CP-009 (`linked`, feature `provider-cp-009`, an rlib
/// until OD-EXT-03) and the selection is the built-in one (CP-019's `admit_dedup`, which its writer runs again). A
/// refusal comes before the grant, so nothing is read or written.
///
/// # Errors
/// `EXT_PROVIDER_MISSING` for a selected pipeline in a build without CP-009 or of another provider release;
/// `ERR_UNSUPPORTED` for another chunking of the built-in release; `ERR_MALFORMED_MESSAGE` for a default its rules
/// refuse.
pub(crate) fn admit_dedup(
    body: &nv_stx_metadata::records::namespace_security_profile::DefaultsUpdate,
    linked: bool,
) -> Result<(), ErrorCode> {
    let Some(d) = &body.dedup else {
        return Ok(());
    };
    let selection = d.selection().map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
    if matches!(selection, nv_stx_types::profile::Selection::None) {
        return Ok(());
    }
    // SEAM-02 INV-DM-16: a selected provider this build does not link is refused, never written as if it were
    if !linked {
        tracing::info!("profile update refused: this build does not link the dedup provider");
        return Err(nv_stx_errors::ext::EXT_PROVIDER_MISSING);
    }
    nv_stx_cp_019_tikv_metadata::namespace_profile::admit_dedup(&selection).map_err(|e| e.code())
}

/// (S4.10b) Whether this build may write `body`'s encryption default: `none` always; a selected profile only when this
/// build links CP-011 (`linked`, feature `provider-cp-011`, an rlib until OD-EXT-03) and the selection is the built-in
/// one (CP-019's `admit_encryption`, which its writer runs again). A refusal comes before the grant, so nothing is read
/// or written.
///
/// # Errors
/// `EXT_PROVIDER_MISSING` for a selected profile in a build without CP-011 or of another provider release;
/// `ERR_UNSUPPORTED` for another suite or settings of the built-in release; `ERR_MALFORMED_MESSAGE` for a default its
/// rules refuse.
pub(crate) fn admit_encryption(
    body: &nv_stx_metadata::records::namespace_security_profile::DefaultsUpdate,
    linked: bool,
) -> Result<(), ErrorCode> {
    // (S4.10b2-2) the forwarded form: a selected default may name no key authority (CP-019 fills it from the
    // namespace's registration in the write's transaction)
    let Some(asked) = body
        .encryption
        .requested()
        .map_err(|_| err::ERR_MALFORMED_MESSAGE)?
    else {
        return Ok(());
    };
    // SEAM-02 INV-DM-16: a selected provider this build does not link is refused, never written as if it were
    if !linked {
        tracing::info!("profile update refused: this build does not link the encryption provider");
        return Err(nv_stx_errors::ext::EXT_PROVIDER_MISSING);
    }
    nv_stx_cp_019_tikv_metadata::namespace_profile::admit_requested(&asked).map_err(|e| e.code())
}

/// `request`'s [`UpdateInput`].
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` for a target chain other than `[tenant, namespace]`, an absent or malformed principal
/// (field 4) or idempotency binding (field 9), or a body the record's codec refuses; `ERR_PRECONDITION_REQUIRED`
/// without `If-Match`; [`admit_compression`]'s, [`admit_encryption`]'s and [`admit_dedup`]'s refusals.
fn update_input(request: &DispatchRequest) -> Result<UpdateInput, ErrorCode> {
    let scope = chain_scope(&request.target_chain).ok_or(err::ERR_MALFORMED_MESSAGE)?;
    // fields 4 and 9 (SEAM-17 §3.2.1): the agent fills both on this route; without them nothing is attributable or
    // replayable, so nothing is written (fail closed before the grant)
    let caller = caller_of(request).ok_or(err::ERR_MALFORMED_MESSAGE)?;
    let if_match = request.if_match.ok_or(err::ERR_PRECONDITION_REQUIRED)?;
    // SEAM-03 INV-MD-38: the metadata crate's own codec (wire, canonical form, the record's rules), never a parse of
    // storage's own (nv-stx5's ask)
    let body =
        nv_stx_metadata::records::namespace_security_profile::decode_defaults_update(&request.body)
            .map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
    admit_compression(&body, cfg!(feature = "provider-cp-010"))?;
    admit_dedup(&body, cfg!(feature = "provider-cp-009"))?;
    admit_encryption(&body, cfg!(feature = "provider-cp-011"))?;
    Ok(UpdateInput {
        scope,
        caller,
        if_match,
        body,
    })
}

/// A profile update admitted up to its grant: the checked request, the boot epoch its event names, the kernel's grant.
struct Admitted {
    input: UpdateInput,
    boot_epoch: u32,
    grant: nv_stx_types::context::NamespaceProfileGrant,
}

/// Everything [`ProductHandler::update`] does before it mints an ID or touches CP-019, in order: the request
/// ([`update_input`]), this process's audit boot epoch ([`boot_epoch_of`]), then the kernel clock and the live view
/// for the grant ([`grant_for`]). A refusal at any step reads nothing after it.
///
/// # Errors
/// [`update_input`]'s; `ERR_DEPENDENCY_UNAVAILABLE` without a boot epoch (no S1 spool, or boot 0), before the clock
/// or the live view is read; [`grant_for`]'s.
fn admit_update<L: nv_stx_kernel::authority::LiveAuthority>(
    request: &DispatchRequest,
    boot: Option<u32>,
    clock: impl FnOnce() -> io::Result<nv_stx_kernel_clock::KernelClockReading>,
    live: impl FnOnce(nv_stx_types::NamespaceScope) -> Result<L, ErrorCode>,
    local: &nv_stx_kernel::authority::LocalService,
) -> Result<Admitted, ErrorCode> {
    let input = update_input(request)?;
    // a live audit source names this process's real boot epoch, never 0; without one the event cannot be written, so
    // nothing is (nv-stx3's SEAM-18 ruling of 13 November 2026)
    let boot_epoch = boot_epoch_of(boot).ok_or(err::ERR_DEPENDENCY_UNAVAILABLE)?;
    let grant = grant_for(input.scope, request.deadline_unix_ms, clock(), live, local)?;
    Ok(Admitted {
        input,
        boot_epoch,
        grant,
    })
}

/// The audit `boot_epoch` an update may name: the S1 spool's boot when known and >= 1, else `None` (the update is
/// refused, `ERR_DEPENDENCY_UNAVAILABLE`, before the grant).
fn boot_epoch_of(boot: Option<u32>) -> Option<u32> {
    boot.filter(|b| *b >= 1)
}

/// The partition of a namespace-level outbox event (SEAM-03 §3.12), and so of the T1 stream's partition bytes.
const PROFILE_PARTITION: u16 = 0;

/// Everything of the profile update's `mgt.namespace.security_profile_updated` event but its versions, which only the
/// transaction reads (SEAM-18 §3.6; KMS 2e (ii-a2)).
struct ProfileEvent {
    event_id: [u8; 16],
    outbox_event_id: nv_stx_types::id::OutboxEventId,
    commit: nv_stx_types::id::CommitId,
    policy_generation: u64,
    node: [u8; 16],
    /// The S1 spool's boot (>= 1), this process's audit `boot_epoch`.
    boot_epoch: u32,
    scope: nv_stx_types::NamespaceScope,
    actor: [u8; 16],
    request_id: [u8; 16],
    occurred_unix_ns: i64,
    encryption_kind: u32,
    key_fingerprint: [u8; 8],
    /// The dispatch's `actor_key_digest`, the event's `idempotency_digest` (field 15) verbatim; `None` leaves it unset.
    idempotency_digest: Option<[u8; 32]>,
}

/// The T1 stream of `scope`'s namespace, partition [`PROFILE_PARTITION`].
fn profile_stream(
    scope: nv_stx_types::NamespaceScope,
) -> nv_stx_telemetry::audit::proto::AuditStreamRef {
    use nv_stx_telemetry::audit::proto;
    proto::AuditStreamRef {
        scope: Some(namespace_scope(scope)),
        stream_kind: proto::StreamKind::T1 as i32,
        partition: PROFILE_PARTITION.to_be_bytes().to_vec(),
    }
}

fn namespace_scope(
    scope: nv_stx_types::NamespaceScope,
) -> nv_stx_telemetry::audit::proto::TelemetryScope {
    use nv_stx_telemetry::audit::proto;
    proto::TelemetryScope {
        kind: proto::ScopeKind::Namespace as i32,
        tenant_id: scope.tenant.as_bytes().to_vec(),
        namespace_id: scope.namespace.as_bytes().to_vec(),
        ..Default::default()
    }
}

impl ProfileEvent {
    /// The event of an admitted update `input` on `local`'s node, naming `boot_epoch`, with the kernel-minted
    /// `(commit, audit event ID, outbox event ID)`, the namespace's `policy_generation`, the dispatch's `request_id`
    /// (field 12; no trace ID) and the time it occurred. [`ProductHandler::update`] builds its event here only.
    fn of(
        input: &UpdateInput,
        boot_epoch: u32,
        local: &nv_stx_kernel::authority::LocalService,
        policy_generation: u64,
        ids: (
            nv_stx_types::id::CommitId,
            [u8; 16],
            nv_stx_types::id::OutboxEventId,
        ),
        request_id: [u8; 16],
        occurred_unix_ns: i64,
    ) -> Self {
        let (commit, event_id, outbox_event_id) = ids;
        Self {
            event_id,
            outbox_event_id,
            commit,
            policy_generation,
            node: *local.issuer.node.as_bytes(),
            boot_epoch,
            scope: input.scope,
            actor: *input.caller.principal.as_bytes(),
            request_id,
            occurred_unix_ns,
            encryption_kind: input.body.encryption.kind,
            key_fingerprint: input.caller.fingerprint,
            idempotency_digest: input.caller.actor_key_digest,
        }
    }

    /// The unencoded event of the version change `from` → `to`.
    fn event(&self, from: u64, to: u64) -> nv_stx_telemetry::audit::proto::AuditEvent {
        use nv_stx_telemetry::audit::proto::{
            self, actor::Actor as ActorForm, audit_details::Details, audit_outcome::Outcome,
            audit_source::Source, mode_stamp::Mode,
        };
        proto::AuditEvent {
            schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
            event_id: self.event_id.to_vec(),
            kind_code: nv_stx_telemetry::audit::kinds::MGT_NAMESPACE_SECURITY_PROFILE_UPDATED,
            stream: Some(profile_stream(self.scope)),
            occurred_unix_ns: self.occurred_unix_ns,
            clock: Some(proto::ClockQualityStamp {
                state: proto::ClockState::Unqualified as i32,
                uncertainty_ns: None,
                policy_generation: 0,
            }),
            source: Some(proto::AuditSource {
                source: Some(Source::Live(proto::LiveSource {
                    node_id: self.node.to_vec(),
                    service: "storage".into(),
                    boot_epoch: u64::from(self.boot_epoch),
                    console_id: Vec::new(),
                })),
            }),
            actor: Some(proto::Actor {
                actor: Some(ActorForm::Principal(proto::PrincipalActor {
                    principal_id: self.actor.to_vec(),
                    ..Default::default()
                })),
            }),
            target: Some(proto::AuditTarget {
                scope: Some(namespace_scope(self.scope)),
                resource_kind: "namespace".into(),
                resource_id: self.scope.namespace.as_bytes().to_vec(),
            }),
            action: PROFILE_ACTION,
            outcome: Some(proto::AuditOutcome {
                outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
            }),
            // field 13 (trace_id) stays unset: no TraceContext reaches this path (nv-stx3's ruling)
            request_id: self.request_id.to_vec(),
            idempotency_digest: self
                .idempotency_digest
                .map_or_else(Vec::new, |d| d.to_vec()),
            mode: Some(proto::ModeStamp {
                mode: Some(Mode::Production(proto::Production {})),
            }),
            details: Some(proto::AuditDetails {
                details: Some(Details::MgtNamespaceSecurityProfileUpdated(
                    proto::MgtNamespaceSecurityProfileUpdated {
                        common: Some(proto::MgtCommon {
                            origin: proto::MgtOrigin::HttpCluster as i32,
                            operation_name: PROFILE_OPERATION.into(),
                            route_registry_version: u32::from(
                                nv_stx_mgmt_api::generated::routes::REGISTRY_VERSION,
                            ),
                            accepted_async: false,
                        }),
                        from_version: from,
                        to_version: to,
                        encryption_kind: self.encryption_kind,
                        key_fingerprint: self.key_fingerprint.to_vec(),
                    },
                )),
            }),
            ..Default::default()
        }
    }

    /// The `audit.required` outbox draft (partition [`PROFILE_PARTITION`]) carrying the encoded event of `from` →
    /// `to`, and the event's ID.
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the SEAM-18 codec refuses the event (a wiring fault): nothing commits without its audit row.
    fn draft(
        self,
        from: u64,
        to: u64,
    ) -> Result<(nv_stx_metadata::authority::OutboxEventDraft, [u8; 16]), nv_stx_errors::NvStxError>
    {
        let data = nv_stx_telemetry::audit::encode(&self.event(from, to)).map_err(|e| {
            tracing::error!(
                err.reason = e.reason(),
                "SCC profile update: the audit event was refused by its codec; nothing commits"
            );
            nv_stx_errors::NvStxError::builder(err::ERR_INTERNAL).build()
        })?;
        Ok((
            nv_stx_metadata::authority::OutboxEventDraft {
                event_id: self.outbox_event_id,
                class: nv_stx_metadata::outbox::EventClass::AuditRequired,
                partition: PROFILE_PARTITION,
                time_ns: self.occurred_unix_ns,
                commit_id: Some(self.commit),
                policy_generation: self.policy_generation,
                // no TraceContext reaches this path; the request ID is not a trace ID
                trace_id: None,
                data,
            },
            self.event_id,
        ))
    }
}

/// The encoded SEAM-18 `AuditRef` of `u`'s T1 audit row in `scope`'s namespace stream (what CP-023's
/// `check_route_audit` demands of the 2xx). A replay answers the first commit's row.
fn profile_audit_ref(
    scope: nv_stx_types::NamespaceScope,
    u: &nv_stx_cp_019_tikv_metadata::namespace_profile::ProfileUpdated,
) -> Vec<u8> {
    use nv_stx_telemetry::audit::proto::{AuditRef, OutboxPosition, audit_ref::Position};
    AuditRef {
        stream: Some(profile_stream(scope)),
        event_id: u.audit_event_id.to_vec(),
        position: Some(Position::Outbox(OutboxPosition {
            partition: u32::from(u.audit.partition),
            commit_order: u.audit.commit_order,
        })),
    }
    .encode_to_vec()
}

impl ProductHandler {
    pub(crate) fn new(
        authority: crate::meta_serve::SharedAuthority,
        stand_ins: nv_stx_cp_019_tikv_metadata::catalog::ProductStandIns,
        own: Arc<crate::acceptor::OwnAdmission>,
        local: nv_stx_kernel::authority::LocalService,
        rt: tokio::runtime::Handle,
        boot_epoch: Option<u32>,
        time: crate::time_sampler::TimeHandle,
    ) -> Self {
        Self {
            authority,
            stand_ins,
            own,
            local,
            rt,
            boot_epoch,
            time,
            staged_release: None,
            staged_descriptor: None,
            releases: None,
            callback: None,
            backup_development: backup_policy::BackupDevelopment::default(),
            #[cfg(feature = "backup-loopback")]
            repository: None,
            #[cfg(feature = "backup-loopback")]
            authz: None,
            #[cfg(all(feature = "dev-gate", feature = "data-path"))]
            jobs: job_request::JobsPort::default(),
            statement_digest: None,
            served: Arc::new(provider_records::ServedNamespaces::none(
                crate::exec::metering_consumer::CONSUMER,
            )),
            metering: None,
            rewrap: None,
            backups: None,
            kms_minter: None,
            system_root: crate::first_tenant::SystemRootCache::default(),
            sealer: None,
        }
    }

    /// (S4.20 P1b-2a) This handler serving `served`, the start's registered namespaces (SEAM-19 owner nv-stx's
    /// condition (5): the one set the 0x0101 operations answer from).
    #[must_use]
    pub(crate) fn with_served(mut self, served: provider_records::ServedNamespaces) -> Self {
        self.served = Arc::new(served);
        self
    }

    /// (S3.9 slice 5) This handler serving `metadata.namespace_job.create` with `port`.
    #[cfg(all(feature = "dev-gate", feature = "data-path"))]
    #[must_use]
    pub(crate) fn with_jobs(mut self, port: job_request::JobsPort) -> Self {
        self.jobs = port;
        self
    }

    /// (S4.19 T3) The exec host's effective metering switch, read by the bucket ownership transfer.
    #[must_use]
    pub(crate) fn with_metering(
        mut self,
        metering: nv_stx_kernel::resources::metering::Metering,
    ) -> Self {
        self.metering = Some(metering);
        self
    }

    /// (S4.18 T2-1d-3b) This handler handing the tickets `metadata.backup.open` opens to `starter`.
    #[must_use]
    pub(crate) fn with_backups(
        mut self,
        starter: Arc<dyn crate::recovery_host::runs::CheckpointStarter>,
    ) -> Self {
        self.backups = Some(starter);
        self
    }

    /// (S4.14) This handler minting `KmsAdminAssertion`s with `minter`.
    #[must_use]
    pub(crate) fn with_kms_minter(
        mut self,
        minter: Option<Arc<crate::scc_session::kms_assertion::ProductMinter>>,
    ) -> Self {
        self.kms_minter = minter;
        self
    }

    /// (S3.6 slice 2) This handler sealing new S3 secrets with `sealer` (`None`: no `Active` member is held, and every
    /// tenant user create is refused before anything is minted).
    #[must_use]
    pub(crate) fn with_sealer(
        mut self,
        sealer: Option<Arc<dyn nv_stx_auth::s3cred::SecretSealer>>,
    ) -> Self {
        self.sealer = sealer;
        self
    }

    /// (S4.18 B3a) This handler serving `repository.get` through `reader`, deciding with `authz`.
    #[cfg(feature = "backup-loopback")]
    #[must_use]
    pub(crate) fn with_repository_reader(
        mut self,
        reader: Arc<dyn repository_get::RepositoryRead>,
        authz: Option<nv_stx_cp_019_tikv_metadata::lb_adapter::AuthzProviders>,
    ) -> Self {
        self.repository = Some(reader);
        self.authz = authz;
        self
    }

    /// (S4.18 B4, F1) This handler with storage's own development switch for a backup destination, read on every use.
    #[must_use]
    pub(crate) fn with_backup_development(
        mut self,
        development: backup_policy::BackupDevelopment,
    ) -> Self {
        self.backup_development = development;
        self
    }

    /// (S1.18 wiring) The verified bootstrap statement's payload digest, the realm confirm's only realm source.
    #[must_use]
    pub(crate) fn with_statement_digest(mut self, digest: Option<[u8; 32]>) -> Self {
        self.statement_digest = digest;
        self
    }

    /// This handler with `descriptor` as the staged release's admitted descriptor (S2.7 task 3 slice 2).
    pub(crate) fn with_staged_descriptor(
        mut self,
        descriptor: Option<Arc<descriptor::StagedDescriptor>>,
    ) -> Self {
        self.staged_descriptor = descriptor;
        self
    }

    /// The schema digest an installation of the staged release pins: its descriptor's, or all-zero for a configless
    /// release.
    fn staged_schema_digest(&self) -> [u8; 32] {
        self.staged_descriptor
            .as_deref()
            .map_or([0; 32], descriptor::StagedDescriptor::schema_digest)
    }

    /// (S2.8) This handler with `callback` as the runner of declared `config.validate` callbacks.
    pub(crate) fn with_callback(
        mut self,
        callback: Option<Arc<dyn descriptor::SettingsCallback>>,
    ) -> Self {
        self.callback = callback;
        self
    }

    /// (S2.7 3e) This handler with `releases` as the node's installed plugin releases.
    pub(crate) fn with_releases(
        mut self,
        releases: Option<Arc<dyn crate::releases::ReleaseStore>>,
    ) -> Self {
        self.releases = releases;
        self
    }

    /// (S2.7 3e) The installed release `release` and its admitted descriptor, from the node's release store
    /// ([`crate::releases`]): `EXT_PROVIDER_MISSING` with no store or no such release here, `EXT_PROVIDER_UNAVAILABLE`
    /// when its tree, or its descriptor, is refused (never a configless fallback, SEAM-16 INV-EXT-08).
    fn installed(
        &self,
        release: &[u8; 32],
    ) -> Result<Arc<descriptor::StagedDescriptor>, ErrorCode> {
        installed_release(self.releases.as_deref(), release)
    }

    /// This handler with `staged` as the release staged on this node (S2.7 task 3 slice 1; `None` refuses every
    /// binding create `EXT_PROVIDER_MISSING`).
    pub(crate) fn with_staged_release(mut self, staged: Option<[u8; 32]>) -> Self {
        self.staged_release = staged;
        self
    }

    /// The live view for `scope`, read now.
    ///
    /// # Errors
    /// The registered code to answer: the namespace read failed (`ERR_DEPENDENCY_UNAVAILABLE`, retryable). WP-D3-17 L2b
    /// (q122): a stale or unread revocation feed is an alert, never a refusal, so it no longer answers here.
    fn live(&self, scope: nv_stx_types::NamespaceScope) -> Result<ProfileLive, ErrorCode> {
        self.rt.block_on(live_view(
            &self.authority,
            &self.stand_ins,
            &self.own,
            self.local,
            scope,
        ))
    }

    fn update(&self, id: &[u8; 16], request: &DispatchRequest) -> DispatchResponse {
        let refuse = |code: ErrorCode| {
            dispatch::problem_response(code, id).unwrap_or_else(|| {
                tracing::error!(code = %code, "SCC profile update: a refusal rendered no problem document");
                DispatchResponse {
                    status: 500,
                    body: Vec::new(),
                    etag_revision: None,
                    audit_ref: Vec::new(),
                }
            })
        };
        // the outbox event carries the namespace's policy generation as the grant's live view read it
        let policy = std::cell::Cell::new(None);
        let Admitted {
            input,
            boot_epoch,
            grant,
        } = match admit_update(
            request,
            self.boot_epoch,
            nv_stx_kernel_clock::read,
            |s| {
                let live = self.live(s)?;
                policy.set(live.namespace.as_ref().map(|n| n.policy_generation.get()));
                Ok(live)
            },
            &self.local,
        ) {
            Ok(a) => a,
            Err(code) => return refuse(code),
        };
        let Some(policy_generation) = policy.get() else {
            // the kernel grants only over a live namespace; never reached
            return refuse(err::ERR_INTERNAL);
        };
        // CommitId (0x0013), AuditEventId (0x00A3) and OutboxEventId (0x0022) are the storage kernel's to mint (SEAM-02)
        let mut entropy = crate::exec::entropy::OsEntropy::new();
        let ids = (
            nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, nv_stx_types::id::CommitKind>(
                &mut entropy,
            ),
            nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, nv_stx_types::id::AuditEventKind>(
                &mut entropy,
            ),
            nv_stx_kernel::ids::mint::<
                nv_stx_kernel::ids::Storage,
                nv_stx_types::id::OutboxEventKind,
            >(&mut entropy),
        );
        let (Ok(commit), Ok(audit_event), Ok(outbox_event)) = ids else {
            tracing::error!("SCC profile update: no CommitId, AuditEventId or OutboxEventId drawn");
            return refuse(err::ERR_INTERNAL);
        };
        let event = ProfileEvent::of(
            &input,
            boot_epoch,
            &self.local,
            policy_generation,
            (commit, *audit_event.as_bytes(), outbox_event),
            *id,
            crate::exec::audit_s1::wall_ns(),
        );
        let UpdateInput {
            scope,
            caller,
            if_match,
            body,
        } = input;
        // the grant was minted for this operation (`grant_for`), so this never refuses
        let Ok(md_scope) = nv_stx_metadata::authority::MetadataScope::for_namespace_profile(
            grant,
            commit,
            caller.principal,
        ) else {
            return refuse(err::ERR_INTERNAL);
        };
        let idem = nv_stx_cp_019_tikv_metadata::namespace_profile::ProfileIdempotency {
            actor: caller.principal,
            key_fingerprint: caller.fingerprint,
            binding_digest: caller.digest,
            operation: PROFILE_OPERATION.into(),
            committed_unix_ms: crate::exec::audit_s1::wall_ns()
                .div_euclid(1_000_000)
                .max(1),
            principal_state_generation: caller.principal_state_generation,
        };
        let result = self.rt.block_on(
            nv_stx_cp_019_tikv_metadata::namespace_profile::update_namespace_profile(
                self.authority.authority(),
                &md_scope,
                if_match,
                body,
                // S4.15 MV-b: the forwarded update carries no protection selection; the stored one is kept
                nv_stx_cp_019_tikv_metadata::namespace_profile::ProtectionRequest::Keep,
                &idem,
                move |from, to| event.draft(from, to),
            ),
        );
        profile_answer(result, scope, id, commit)
    }
}

/// The dispatch answer to CP-019's result for `scope`: a commit or a replay is 200 with the version, its ETag and the
/// encoded T1 AuditRef of the first commit's row (a replay's is byte-identical); `MD_AMBIGUOUS_COMMIT` carries `commit`
/// to reconcile by; any other refusal is its registered problem document, so a concurrent loser's `MD_CONFLICT` reaches
/// the client as its registry's retryable `overloaded`/`backoff`, never a 2xx and never `ERR_IDEMPOTENCY_KEY_REUSED`.
fn profile_answer(
    result: Result<
        nv_stx_cp_019_tikv_metadata::namespace_profile::ProfileUpdated,
        nv_stx_errors::NvStxError,
    >,
    scope: nv_stx_types::NamespaceScope,
    id: &[u8; 16],
    commit: nv_stx_types::id::CommitId,
) -> DispatchResponse {
    let internal = || DispatchResponse {
        status: 500,
        body: Vec::new(),
        etag_revision: None,
        audit_ref: Vec::new(),
    };
    match result {
        Ok(u) => {
            tracing::info!(
                profile_version = u.version,
                replayed = u.replayed,
                audit.partition = u.audit.partition,
                audit.commit_order = u.audit.commit_order,
                "SCC profile update: 0xC0 version committed with its T1 audit row and idempotency record"
            );
            let v = u.version;
            DispatchResponse {
                status: 200,
                body: format!("{{\"profile_version\":\"{v}\"}}").into_bytes(),
                etag_revision: Some(v),
                audit_ref: profile_audit_ref(scope, &u),
            }
        }
        // SEAM-20 INV-ERR-13: an unknown outcome carries the commit identity to reconcile by
        Err(e) if e.code() == nv_stx_errors::md::MD_AMBIGUOUS_COMMIT => {
            let reconcile = nv_stx_errors::map::problem::ProblemReconcile {
                kind: nv_stx_errors::map::problem::ProblemReconcileKind::Commit,
                id: commit.to_text(),
            };
            dispatch::problem_response_reconciled(e.code(), id, Some(reconcile))
                .or_else(|| dispatch::problem_response(err::ERR_INTERNAL, id))
                .unwrap_or_else(internal)
        }
        Err(e) => {
            tracing::warn!(code = %e.code(), "SCC profile update refused by CP-019");
            // (S4.10b2-2; nv-stx3's SEAM-17 ruling Q5 (a)) a binding refusal names the field that differs from the
            // registration, never its value
            let named = nv_stx_cp_019_tikv_metadata::namespace_profile::field_of(&e)
                .filter(|_| e.code() == nv_stx_errors::mgt::MGT_FIELD_INVALID)
                .and_then(|field| {
                    let params = std::collections::BTreeMap::from([(
                        "field".to_owned(),
                        nv_stx_errors::map::problem::ParamValue::Text(field.to_owned()),
                    )]);
                    dispatch::problem_response_with_params(e.code(), id, params)
                });
            named
                .or_else(|| dispatch::problem_response(e.code(), id))
                .or_else(|| dispatch::problem_response(err::ERR_INTERNAL, id))
                .unwrap_or_else(internal)
        }
    }
}

// (S1.18 step 4) the product's inputs to one `internal.auz.session_resolve`: the same store, admission and runtime the
// profile update uses, and the verified catalog's cluster
impl crate::scc_session::SessionResolveDeps for ProductHandler {
    type Authority = nv_stx_cp_019_tikv_metadata::authority::TikvAuthority;
    type Live = crate::scc_session::AdmissionLive;
    fn authority(&self) -> &Self::Authority {
        self.authority.authority()
    }
    fn cluster(&self) -> Option<nv_stx_types::id::ClusterId> {
        self.stand_ins.cluster()
    }
    fn local(&self) -> &nv_stx_kernel::authority::LocalService {
        &self.local
    }
    fn time(&self) -> Option<nv_stx_auth::cluster_session::wire::ServedTime> {
        // SEAM-14 OD-AUZ-05: (XO ruling TT-A1) the T2 Evaluator's qualified time, never the kernel or system clock
        let (q, quality) = self.time.now().ok()?;
        crate::scc_session::served_time(&q, quality)
    }
    fn live(&self) -> Result<Self::Live, ErrorCode> {
        Ok(session_live(&self.own, self.local))
    }
    fn kms_minter(&self) -> Option<&dyn crate::scc_session::kms_assertion::KmsMinter> {
        self.kms_minter
            .as_deref()
            .map(|m| m as &dyn crate::scc_session::kms_assertion::KmsMinter)
    }
    fn development(&self) -> bool {
        // pilot shortcut 7b.3 (1): storage's own node state, never a request field
        crate::node_mode::at_start().mode == nv_stx_config::devmode::NodeMode::Development
    }
    fn system_root(&self) -> Option<nv_stx_types::id::PrincipalId> {
        // SEAM-14 INV-AUZ-17: (S4.2-D) only the SystemRoot 0x2D record written for this node's verified statement names
        // the root; no statement, no record, another statement's or a failed read is None (fail closed), and only a
        // positive answer is cached (the record is insert-only and never deleted)
        self.system_root
            .get_or_read(self.statement_digest, |digest| {
                let live = session_live(&self.own, self.local);
                let deadline = nv_stx_errors::Deadline::after(
                    std::time::Instant::now(),
                    crate::first_tenant::SYSTEM_ROOT_READ_BUDGET,
                );
                self.rt.block_on(crate::first_tenant::read_system_root_now(
                    self.authority.authority(),
                    &live,
                    &self.local,
                    digest,
                    deadline,
                ))
            })
    }
    fn namespace_known(&self, scope: &nv_stx_types::NamespaceScope) -> bool {
        use nv_stx_cp_019_tikv_metadata::lb_adapter::GuardStandIns as _;
        // SEAM-03 OD-MD-29: the verified catalog answers only for the asked [tenant, namespace], as for #2308's grant
        // SEAM-03 INV-MD-61 OD-MD-36: namespace-to-tenant comes from the stand-in until NamespaceOwnership has a body
        // and a writer (nv-stx5's ruling, 15 Nov 2026); no stand-in or a namespace newer than the catalog is concealed,
        // never an allow and never generation 0
        self.stand_ins.namespace_authority(scope).is_some()
    }
    fn namespace_owned(
        &self,
        scope: &nv_stx_types::NamespaceScope,
        subject: nv_stx_types::id::PrincipalId,
    ) -> bool {
        // (S3.6 slice 1b) a namespace created after the catalog: its NamespaceOwnership row, read under its own grant
        crate::scc_session::evaluate::namespace_owned_by_row(self, scope, subject)
    }
    fn block_on<F: std::future::Future>(&self, f: F) -> F::Output {
        self.rt.block_on(f)
    }
}

// (S1.18 issuer) the two IDs one session issue mints, from the OS entropy source
impl crate::scc_issue::IssueDeps for ProductHandler {
    fn mint_issue_ids(
        &self,
    ) -> Option<(nv_stx_types::id::CredentialId, nv_stx_types::id::CommitId)> {
        use crate::exec::entropy::OsEntropy;
        use nv_stx_kernel::ids::{self, Storage};
        // SEAM-02 INV-DM-24: kernel-issued and random; an entropy failure is an error, never a substitute
        // SEAM-02 INV-DM-32: (nv-stx's ruling Q4, 13 November 2026) the S1.18 session issue is a second call site of the
        // `STORAGE_PILOT_ISSUED` CredentialId kind: the cluster session's ID, minted in the issue's scope
        let session = ids::mint::<Storage, nv_stx_types::id::CredentialKind>(&mut OsEntropy::new());
        let commit = ids::mint::<Storage, nv_stx_types::id::CommitKind>(&mut OsEntropy::new());
        session.ok().zip(commit.ok())
    }
}

/// The live view for `scope`, read now: this instance's admission as verified now (`None`: refused) and the namespace's
/// values as CP-019 reads them (`None`: unknown, another tenant's or not `Active`). [`ProductHandler::live`]'s, and (S4.20
/// P1b-2a) the product start's registration's.
///
/// # Errors
/// The registered code to answer: the namespace read failed (`ERR_DEPENDENCY_UNAVAILABLE`, retryable). WP-D3-17 L2b
/// (q122): a stale or unread revocation feed is an alert, never a refusal, so it no longer answers here.
pub(crate) async fn live_view(
    authority: &crate::meta_serve::SharedAuthority,
    stand_ins: &nv_stx_cp_019_tikv_metadata::catalog::ProductStandIns,
    own: &crate::acceptor::OwnAdmission,
    local: nv_stx_kernel::authority::LocalService,
    scope: nv_stx_types::NamespaceScope,
) -> Result<ProfileLive, ErrorCode> {
    // SEAM-13 INV-ID-09: expired, revoked or invalid: the kernel refuses the grant (concealed)
    let admission = own.admitted_now().ok();
    let facts = nv_stx_cp_019_tikv_metadata::lb_adapter::exec_reads::read_exec_facts(
        authority, stand_ins, &scope, None,
    )
    .await
    .map_err(|e| {
        tracing::warn!(code = %e.code(), "SCC profile update: the namespace view was not read");
        err::ERR_DEPENDENCY_UNAVAILABLE
    })?;
    let namespace = facts
        .namespace
        .map(|v| nv_stx_kernel::authority::LiveNamespace {
            profile: nv_stx_types::profile::NamespaceProfileRef {
                profile_id: v.profile_id,
                profile_version: v.profile_version,
                trust_class: v.trust_class,
            },
            policy_generation: v.policy_generation,
            storage_format: nv_stx_types::context::StorageFormatVersion(
                v.storage_format_version.get(),
            ),
            namespace_epoch: v.namespace_epoch,
        });
    Ok(ProfileLive {
        local,
        admission,
        scope,
        namespace,
    })
}

// (S4.20 P1b-1) the generic provider operations' store, live view and commit identity
impl provider_records::ProviderOpsDeps for ProductHandler {
    type Authority = nv_stx_cp_019_tikv_metadata::authority::TikvAuthority;
    type Live = ProfileLive;
    fn authority(&self) -> &Self::Authority {
        self.authority.authority()
    }
    fn local(&self) -> &nv_stx_kernel::authority::LocalService {
        &self.local
    }
    fn live(&self, scope: nv_stx_types::NamespaceScope) -> Result<ProfileLive, ErrorCode> {
        ProductHandler::live(self, scope)
    }
    fn commit_id(&self) -> Result<nv_stx_types::id::CommitId, ErrorCode> {
        use crate::exec::entropy::OsEntropy;
        use nv_stx_kernel::ids::{self, Storage};
        // SEAM-02 INV-DM-24: kernel-issued and random; an entropy failure is an error, never a substitute
        ids::mint::<Storage, nv_stx_types::id::CommitKind>(&mut OsEntropy::new())
            .map_err(|_| err::ERR_INTERNAL)
    }
    fn block_on<F: std::future::Future>(&self, f: F) -> F::Output {
        self.rt.block_on(f)
    }
    fn served(&self) -> &provider_records::ServedNamespaces {
        &self.served
    }
    fn trusted_now(
        &self,
    ) -> Result<
        (
            nv_stx_locks::time::QualifiedNow,
            nv_stx_locks::time::TimeQuality,
        ),
        nv_stx_locks::time::TimeUnavailable,
    > {
        // SEAM-06 INV-LK-51: (nv-stx8's Q5 (e)) the T2 Evaluator's qualified time, never the kernel or system clock
        self.time.now()
    }
    fn development(&self) -> bool {
        crate::node_mode::at_start().development_epoch_active()
    }
    fn boot_epoch(&self) -> Option<u32> {
        boot_epoch_of(self.boot_epoch)
    }
}

// (S4.21) the one ID a session revoke mints: its commit's self-mark, from the OS entropy source
impl crate::scc_issue::RevokeDeps for ProductHandler {
    fn mint_revoke_commit(&self) -> Option<nv_stx_types::id::CommitId> {
        use crate::exec::entropy::OsEntropy;
        use nv_stx_kernel::ids::{self, Storage};
        // SEAM-02 INV-DM-24: kernel-issued and random; an entropy failure is an error, never a substitute
        ids::mint::<Storage, nv_stx_types::id::CommitKind>(&mut OsEntropy::new()).ok()
    }
}

// (S1.18 wiring) the realm confirm's one input beyond the verifier's: the product start's verified statement
impl crate::scc_issue::RealmConfirmDeps for ProductHandler {
    fn statement_digest(&self) -> Option<[u8; 32]> {
        self.statement_digest
    }
}

/// `ProductHandler::live`'s answer over storage's shared own admission `own` (the one the feed watch alerts on).
/// q122 (L2b): a stale or unread revocation feed raises an alert and never refuses, so it is no error here.
/// SEAM-13 INV-ID-09: expired, revoked or invalid is `admission: None`, and the kernel refuses the grant.
pub(crate) fn session_live(
    own: &crate::acceptor::OwnAdmission,
    local: nv_stx_kernel::authority::LocalService,
) -> crate::scc_session::AdmissionLive {
    crate::scc_session::AdmissionLive {
        local,
        admission: own.admitted_now().ok(),
    }
}

impl MetadataHandler for ProductHandler {
    fn handle(&self, origin: &Origin, request: &DispatchRequest) -> DispatchResponse {
        self.handle_routed(origin, None, request)
    }

    fn handle_routed(
        &self,
        origin: &Origin,
        route: Option<&str>,
        request: &DispatchRequest,
    ) -> DispatchResponse {
        let Ok(id) = <[u8; 16]>::try_from(request.request_id.as_slice()) else {
            // decode_request checked it; never reached
            return DispatchResponse {
                status: 500,
                body: Vec::new(),
                etag_revision: None,
                audit_ref: Vec::new(),
            };
        };
        match request.operation.as_str() {
            OP_PROFILE_UPDATE => self.update(&id, request),
            plugin_binding::OP_BINDING_CREATE => self.create_binding(&id, request),
            plugin_binding::OP_BINDING_ENABLE => {
                self.change_binding(&id, request, plugin_binding::Change::Enable)
            }
            plugin_binding::OP_BINDING_DISABLE => {
                self.change_binding(&id, request, plugin_binding::Change::Disable)
            }
            plugin_binding::OP_BINDING_CONFIG_GET => self.config_get(&id, request),
            plugin_binding::OP_BINDING_CONFIG_UPDATE => self.config_update(&id, request),
            plugin_binding::OP_BINDING_CONFIG_OPTIONS => self.config_options(&id, request),
            plugin_binding::OP_BINDING_GET => self.read_binding(&id, request),
            tenant_installation::OP_INSTALLATION_CREATE => self.create_installation(&id, request),
            tenant_installation::OP_INSTALLATION_ENABLE => {
                self.change_installation(&id, request, tenant_installation::Verb::Enable)
            }
            tenant_installation::OP_INSTALLATION_DISABLE => {
                self.change_installation(&id, request, tenant_installation::Verb::Disable)
            }
            tenant_installation::OP_INSTALLATION_GET
            | tenant_installation::OP_INSTALLATION_LIST => self.read_installations(&id, request),
            role_binding::OP_ROLE_BINDING_CREATE => self.role_binding(&id, request, true),
            role_binding::OP_ROLE_BINDING_REVOKE => self.role_binding(&id, request, false),
            // (S4.3 slices (a)+(b)) admitted for CP-023 only (`allowed`); the decision is CP-019's
            key_rewrap::OP_KEY_REWRAP => self.key_rewrap(&id, request),
            // (S4.10b2-1) admitted for CP-023 only (`allowed`); storage checks the relayed evidence before any write
            security_domain_registration::OP_SDR_RECORD => {
                self.security_domain(&id, request, security_domain_registration::Mode::Record)
            }
            // (S4.10b2-1b) admitted for CP-023 only (`allowed`); the same evidence checks, then reads only
            security_domain_registration::OP_SDR_CHECK => {
                self.security_domain(&id, request, security_domain_registration::Mode::Check)
            }
            backup_policy::OP_BACKUP_POLICY_CREATE => self.create_backup_policy(&id, request),
            dispatch::OPERATION_BACKUP_POLICY_GET => self.backup_policy_get(&id, request),
            dispatch::OPERATION_BACKUP_OPEN => self.backup_open(&id, request),
            dispatch::OPERATION_BACKUP_GET => self.backup_get(&id, request),
            dispatch::OPERATION_IMPORT_ADMIT => self.import_admit(&id, request),
            dispatch::OPERATION_IMPORT_GET => self.import_get(&id, request),
            dispatch::OPERATION_RESTORE_CREATE => self.restore_create(&id, request),
            dispatch::OPERATION_RESTORE_GET => self.restore_get(&id, request),
            dispatch::OPERATION_RESTORE_ABORT => self.restore_abort(&id, request),
            dispatch::OPERATION_RESTORE_VALIDATE => self.restore_validate(&id, request),
            dispatch::OPERATION_RESTORE_START => self.restore_start(&id, request),
            #[cfg(feature = "backup-loopback")]
            dispatch::OPERATION_REPOSITORY_GET => self.repository_get(&id, request),
            #[cfg(all(feature = "dev-gate", feature = "data-path"))]
            job_request::OP_JOB_CREATE => self.job_request(&id, request),
            limits::OP_TENANT_LIMITS_GET | limits::OP_NAMESPACE_LIMITS_GET => {
                self.limits_get(&id, request)
            }
            limits::OP_NAMESPACE_LIMITS_UPDATE => self.limits_update(&id, request),
            bucket_ownership::OP_BUCKET_OWNERSHIP_TRANSFER => {
                self.bucket_ownership_transfer(&id, request)
            }
            // (S4.2-B) admitted for CP-023 only (`allowed`); the super administrator is CP-019's in-transaction decision
            limits::OP_TENANT_LIMITS_UPDATE => self.tenant_limits_update(&id, request),
            // S4.19 T3 user grant: admitted for CP-023 only (`allowed`); CP-019 decides the caller
            limits::user::OP_USER_LIMITS_GET => self.user_limits_get(&id, request),
            limits::user::OP_USER_LIMITS_UPDATE => self.user_limits_update(&id, request),
            // (S4.2-C) admitted for CP-023 only (`allowed`); the grant is CP-019's in-transaction decision
            system_role_binding::OP_SYSTEM_ROLE_BINDING_CREATE => {
                self.system_role_binding_create(&id, request)
            }
            // (S3.6 slice 1a) admitted for CP-023 only (`allowed`); the create is CP-019's in-transaction decision
            tenant_create::OP_TENANT_CREATE => self.tenant_create(&id, request),
            // (S4.10 P2 (b)) admitted for CP-023 only (`allowed`); the issue is CP-019's in-transaction decision
            credential_reset_issue::OP_CREDENTIAL_RESET_ISSUE => {
                self.credential_reset_issue(origin, &id, request)
            }
            // (S3.6 slice 1b) admitted for CP-023 only (`allowed`); the create is CP-019's in-transaction decision
            namespace_create::OP_NAMESPACE_CREATE => self.namespace_create(&id, request),
            limits::OP_NAMESPACE_USAGE_GET => self.usage_get(&id, request),
            limits::OP_TENANT_USAGE_GET => self.tenant_usage_get(&id, request),
            tenants::OP_TENANTS_GET | tenants::OP_TENANTS_LIST => self.tenant_read(&id, request),
            // S4.19 task 1 slice 5: admitted for CP-023 only (`allowed`); the system-role decision is the agent's
            system_tenants::OP_SYSTEM_TENANTS_GET | system_tenants::OP_SYSTEM_TENANTS_LIST => {
                system_tenants::answer(self, &id, request, nv_stx_kernel_clock::read())
            }
            // S4.19 task 1 slice 6: admitted for CP-023 only (`allowed`); the system-role decision is the agent's
            system_namespaces::OP_SYSTEM_TENANT_NAMESPACES_LIST
            | system_namespaces::OP_SYSTEM_NAMESPACES_GET => system_namespaces::answer(
                self,
                &self.stand_ins,
                &id,
                request,
                nv_stx_kernel_clock::read(),
            ),
            tenant_users::OP_TENANT_USERS_GET | tenant_users::OP_TENANT_USERS_LIST => {
                self.tenant_user_read(&id, request)
            }
            tenant_namespaces::OP_TENANT_NAMESPACES_LIST | tenant_namespaces::OP_NAMESPACES_GET => {
                self.namespace_read(&id, request)
            }
            namespace_buckets::OP_NAMESPACE_BUCKETS_GET
            | namespace_buckets::OP_NAMESPACE_BUCKETS_LIST => {
                self.namespace_bucket_read(&id, request)
            }
            // q143 PR 3: admitted for CP-023 only (`allowed`, then the kernel's mint)
            bucket_integrity::OP_BUCKET_INTEGRITY_GET => self.bucket_integrity_get(&id, request),
            bucket_integrity::OP_BUCKET_INTEGRITY_UPDATE => {
                self.bucket_integrity_update(&id, request)
            }
            // S5.8 slice 1 part E: admitted for CP-023 only (`allowed`, then the kernel's mint)
            ingress_groups::OP_INGRESS_GROUP_GET => {
                ingress_groups::answer(self, origin, &id, request, nv_stx_kernel_clock::read())
            }
            // S5.8 slice 2 part E: admitted for CP-023 only (`allowed`, then the kernel's two mints)
            ingress_groups::put::OP_INGRESS_GROUP_PUT => ingress_groups::put::answer(
                self,
                origin,
                &id,
                request,
                nv_stx_kernel_clock::read(),
                self.boot_epoch,
            ),
            // (SEAM-06 §3.15.5) admitted for CP-023 only (`allowed`, rechecked by the handler; the change's two kernel mints)
            time_policy::OP_TIME_POLICY_GET => {
                time_policy::answer_get(self, self, origin, &id, request)
            }
            time_policy::OP_TIME_POLICY_PUT => time_policy::answer_put(
                self,
                self,
                origin,
                &id,
                request,
                nv_stx_kernel_clock::read(),
                self.boot_epoch,
            ),
            // S3.6 slice 2: admitted for CP-023 only (`allowed`, then the kernel's two mints)
            tenant_user::OP_TENANT_USER_CREATE => tenant_user::answer(
                self,
                origin,
                &id,
                request,
                nv_stx_kernel_clock::read(),
                self.boot_epoch,
                self.sealer.as_deref(),
            ),
            // S3.6 slice 3: admitted for CP-023 only (`allowed`, then the kernel's two mints)
            tenant_user_credential::OP_TENANT_USER_CREDENTIAL_CREATE => {
                tenant_user_credential::answer(
                    self,
                    origin,
                    &id,
                    request,
                    nv_stx_kernel_clock::read(),
                    self.boot_epoch,
                    self.sealer.as_deref(),
                )
            }
            // S3.6 slice 4: admitted for CP-023 only (`allowed`, then the kernel's two mints); no sealer
            tenant_user_credential_revoke::OP_TENANT_USER_CREDENTIAL_REVOKE => {
                tenant_user_credential_revoke::answer(
                    self,
                    origin,
                    &id,
                    request,
                    nv_stx_kernel_clock::read(),
                    self.boot_epoch,
                )
            }
            membership::OP_MEMBERSHIP_GET => self.membership_get(&id, request),
            membership::OP_MEMBERSHIP_DECLARE => {
                self.membership_declare(AdminOp::Declare, &id, request)
            }
            // S6.23 M9-2b: drain and remove share the declare's checks and transaction
            membership::OP_MEMBERSHIP_DRAIN => {
                self.membership_declare(AdminOp::Drain, &id, request)
            }
            membership::OP_MEMBERSHIP_REMOVE => {
                self.membership_declare(AdminOp::Remove, &id, request)
            }
            // S4.20 P1b-1: admitted for CP-023 only (`allowed`), then its tables and the kernel's mint
            provider_records::OP_CONSUMER_READ => provider_records::answer_read(
                self,
                origin,
                &id,
                request,
                nv_stx_kernel_clock::read(),
            ),
            provider_records::OP_CONSUMER_ACK | provider_records::OP_RECORDS_COMMIT => {
                provider_records::answer_commit(
                    self,
                    origin,
                    route,
                    &id,
                    request,
                    nv_stx_kernel_clock::read(),
                )
            }
            // S4.20 P1b-2a: admitted for CP-023 only (`allowed`); the start's served set, no store read
            provider_records::OP_CONSUMER_NAMESPACES => {
                provider_records::answer_namespaces(&self.served, origin, &id, request)
            }
            // S4.20 P1b-3a: admitted for CP-023 only (`allowed`), then its (provider, caller) table and the kernel's mint
            provider_records::OP_RECORDS_READ => provider_records::answer_records_read(
                self,
                origin,
                &id,
                request,
                nv_stx_kernel_clock::read(),
            ),
            // S4.20 P4b2: admitted for CP-023 only (`allowed`), inside the reconciliation create only (its handler)
            provider_records::OP_METERING_LEVELS => provider_records::answer_metering_levels(
                self,
                origin,
                route,
                &id,
                request,
                nv_stx_kernel_clock::read(),
            ),
            // (S1.18 step 4) admitted only under the Authorization role for the host origin (`scc_session::allowed`)
            crate::scc_session::OP_SESSION_RESOLVE => {
                crate::scc_session::answer(self, origin, &id, request)
            }
            // (S1.18 issuer) admitted the same way, host origin only (`scc_session::allowed`)
            crate::scc_session::OP_ACCOUNT_LOOKUP => {
                crate::scc_issue::answer_lookup(self, origin, &id, request)
            }
            crate::scc_session::OP_SESSION_ISSUE => {
                crate::scc_issue::answer_issue(self, origin, &id, request)
            }
            // (S4.21) the cluster logout's revoke, admitted the same way
            crate::scc_session::OP_SESSION_REVOKE => {
                crate::scc_issue::answer_revoke(self, origin, &id, request)
            }
            // (S4.10 P2 (c)) the pre-auth credential-reset redeem, admitted the same way
            credential_reset_redeem::OP_CREDENTIAL_RESET_REDEEM => {
                self.credential_reset_redeem(origin, &id, request)
            }
            // (S1.18 wiring) the agent's start-time realm confirm, admitted the same way
            crate::scc_session::OP_REALM_CONFIRM => {
                crate::scc_issue::answer_realm_confirm(self, origin, &id, request)
            }
            // (S4.21) admitted only under the Authorization role for the host origin (`scc_session::allowed`)
            crate::scc_session::OP_EVALUATE => {
                crate::scc_session::evaluate::answer(self, origin, &id, request)
            }
            // test-clock slice (a): admitted for the host origin only (`allowed`); the handler rechecks the caller
            test_clock_frontier::OP_TEST_CLOCK_FRONTIER => {
                test_clock_frontier::answer(self, origin, &id, request)
            }
            // test-clock slice (c): admitted for the host origin only (`allowed`); the handler rechecks the caller
            test_clock_script::OP_TEST_CLOCK_SCRIPT => {
                test_clock_script::answer(self, origin, &id, request)
            }
            // (S4.18 T5-1) admitted for CP-005 only (`allowed`), each inside its own route
            dispatch::OPERATION_BACKUP_EXPORT => self.backup_export(&id, request),
            dispatch::OPERATION_BACKUP_EXPORT_GET => self.backup_export_get(&id, request),
            // the allowlists name nothing else; a new entry needs its own arm here
            _ => {
                dispatch::problem_response(err::ERR_UNSUPPORTED, &id).unwrap_or(DispatchResponse {
                    status: 501,
                    body: Vec::new(),
                    etag_revision: None,
                    audit_ref: Vec::new(),
                })
            }
        }
    }
}

/// Binds storage's supervisor socket and serves the metadata dispatch for the life of the process (the one start line
/// in `serve.rs`). A launch without `NVSTX_INSTANCE_TOKEN` (no agent manages this process, as on a bench bed) or a
/// socket the `Binder` refuses serves no SCC; the start continues and the agent's dispatch finds no role session.
#[allow(
    clippy::too_many_arguments,
    reason = "the staged release (S2.7), a backup destination switch (S4.18 B4), the bootstrap statement digest (S1.18) and the capability answer (S4.13) are all start-time inputs of the one handler"
)]
pub(crate) fn start(
    authority: &crate::meta_serve::SharedAuthority,
    catalog: &nv_stx_cp_019_tikv_metadata::catalog::ProductStandIns,
    own: &Arc<crate::acceptor::OwnAdmission>,
    local: nv_stx_kernel::authority::LocalService,
    boot_epoch: Option<u32>,
    time: crate::time_sampler::TimeHandle,
    staged: Staged,
    backup_development: backup_policy::BackupDevelopment,
    statement_digest: Option<[u8; 32]>,
    capability: Arc<crate::capability::Held>,
    configure: impl FnOnce(ProductHandler) -> ProductHandler,
) {
    if boot_epoch.is_none() {
        tracing::warn!(
            "SCC profile update: no audit boot epoch (the S1 spool did not open); every update will be refused"
        );
    }
    // S1.6 task 5: the storage discovery query reads the host under the signed catalog's cluster, as the pool opening
    // does (zero without a catalog: IDs are never zero, so no descriptor reads as ours)
    let cluster = catalog.cluster().map_or([0; 16], |c| *c.as_bytes());
    spawn(
        configure(
            ProductHandler::new(
                authority.clone(),
                catalog.clone(),
                Arc::clone(own),
                local,
                tokio::runtime::Handle::current(),
                boot_epoch,
                time,
            )
            .with_staged_release(staged.release)
            .with_staged_descriptor(staged.descriptor)
            .with_releases(staged.releases)
            .with_callback(staged.callback)
            .with_backup_development(backup_development)
            .with_statement_digest(statement_digest),
        ),
        capability,
        Arc::new(crate::pools::HostDiscovery::host(cluster)),
    );
}

/// (S2.7 3e) [`ProductHandler::installed`] over `store`: the installed release `release` and its admitted descriptor
/// (`EXT_PROVIDER_MISSING` with no store).
///
/// # Errors
/// The store's refusal, or `EXT_PROVIDER_UNAVAILABLE` for a refused descriptor.
pub(crate) fn installed_release(
    store: Option<&dyn crate::releases::ReleaseStore>,
    release: &[u8; 32],
) -> Result<Arc<descriptor::StagedDescriptor>, ErrorCode> {
    let Some(store) = store else {
        return Err(nv_stx_errors::ext::EXT_PROVIDER_MISSING);
    };
    let r = store.plugin(release)?;
    let d = descriptor::StagedDescriptor::admit(&r.descriptor).map_err(|e| {
        tracing::warn!(reason = %e, "releases: an installed release's descriptor is refused");
        nv_stx_errors::ext::EXT_PROVIDER_UNAVAILABLE
    })?;
    // the manifest pins the schema digest the descriptor declares (SEAM-16 §3.22); any other is refused
    if d.schema_digest() != r.schema_digest {
        tracing::warn!(
            "releases: the descriptor's schema digest is not the manifest's config.schema_sha256"
        );
        return Err(nv_stx_errors::ext::EXT_PROVIDER_UNAVAILABLE);
    }
    Ok(Arc::new(d))
}

/// The release staged on this node and its admitted descriptor ([`start`]'s input; S2.7 task 3 slices 1 and 2).
pub(crate) struct Staged {
    /// `[dev_gate] release_digest`; `None` refuses every create `EXT_PROVIDER_MISSING`.
    pub(crate) release: Option<[u8; 32]>,
    /// `[dev_gate] descriptor`, admitted; `None`: the release is configless.
    pub(crate) descriptor: Option<Arc<descriptor::StagedDescriptor>>,
    /// (S2.7 3e) The node's installed plugin releases, used when `release` is `None`.
    pub(crate) releases: Option<Arc<dyn crate::releases::ReleaseStore>>,
    /// (S2.8) The runner of declared `config.validate` callbacks; `None` refuses every settings write under one.
    pub(crate) callback: Option<Arc<dyn descriptor::SettingsCallback>>,
}

/// [`start`]'s body over an already built handler, the capability answer decided at start and the discovery behind
/// the storage discovery query.
fn spawn(
    handler: ProductHandler,
    capability: Arc<crate::capability::Held>,
    discover: Arc<dyn crate::pools::Discover>,
) {
    let launch = match SccLaunch::from_process() {
        Ok(l) => l.with_capability(capability),
        Err(e) => {
            tracing::warn!(reason = %e, "storage supervisor channel not served: no launch identity");
            return;
        }
    };
    let ids = (
        proc_ids::read_account_uid(AGENT_ACCOUNT),
        nv_stx_net::bind::read_group_gid(AGENT_ACCOUNT),
    );
    let (Ok(uid), Ok(gid)) = ids else {
        tracing::warn!(
            account = AGENT_ACCOUNT,
            "storage supervisor channel not served: no agent account or group"
        );
        return;
    };
    let ep = match bind(Path::new(RUNTIME_DIR), uid, gid, launch) {
        Ok(ep) => Arc::new(ep),
        Err(e) => {
            tracing::error!(reason = %e, "storage supervisor channel not served: the socket was refused");
            return;
        }
    };
    let handler = Arc::new(handler);
    let spawned = std::thread::Builder::new()
        .name("storage-scc-accept".to_owned())
        .spawn(move || accept_loop(&ep, &handler, Some(&discover)));
    if let Err(e) = spawned {
        tracing::error!(error = %e, "storage supervisor channel: the accept thread did not start");
    }
}

pub(crate) mod backup_policy;
// S4.18 T2-1d-3b: `metadata.backup.open` and `metadata.backup.get`, behind `POST`/`GET N/backups`
pub(crate) mod backups;
// (S4.18 T5-2) the import admission and its state read
pub(crate) mod descriptor;
// S4.18 T5-1: `metadata.backup.export` and `metadata.backup.export_get`, behind `POST N/backups/{ck}/export` and its GET
pub(crate) mod exports;
pub(crate) mod imports;
mod plugin_binding;
pub(crate) mod policy_get;
#[cfg(feature = "backup-loopback")]
pub(crate) mod repository_get;
// S3.9 slice 5: a namespace's job request (the user-callable job.requested entry)
#[cfg(all(feature = "dev-gate", feature = "data-path"))]
pub(crate) mod job_request;
// S4.18 T4-1c: `metadata.restore.create`, `.get` and `.abort`, behind `N/restores`
pub(crate) mod restores;
mod tenant_installation;
// S4.7 slice 5: the role-binding create and revoke
mod role_binding;
// S4.3 slices (a)+(b): the key-rewrap step
pub(crate) mod key_rewrap;
// S4.10b2-1: the key-domain registration record (0xC3)
pub(crate) mod security_domain_registration;
// WP-D3-19 task 2: the tenant and namespace limits operations
mod limits;
// S4.19 T3: the bucket ownership transfer
mod bucket_ownership;
// S4.19 task 1: the tenant root's own tenant, get and list
mod tenants;
// S4.19 task 1 slice 3: the tenant root's own tenant's users, get and list
mod tenant_users;
// S4.19 task 1 slice 5: a system caller's tenant get and list
mod system_tenants;
// S4.19 task 1 slice 6: a system caller's namespace list of one tenant and namespace get
mod system_namespaces;
// S4.19 task 1 slice 4: the tenant root's own tenant's namespaces, list and get
mod tenant_namespaces;
// S4.19 task 1 slice 2: a namespace's buckets, get and list
mod namespace_buckets;
// S4.2-C: the System super-admin grant
pub(crate) mod system_role_binding;
// S3.6 slice 1a: the super administrator's tenant create
mod tenant_create;
// S4.10 P2 (b): the super administrator's credential reset issue of a tenant user
mod credential_reset_issue;
// S4.10 P2 (c): the pre-auth credential-reset redeem (agent host origin, Authorization role)
pub(crate) mod credential_reset_redeem;
// S3.6 slice 1b: the super administrator's namespace create in a tenant
mod namespace_create;
// S5.8 slice 1 part E: the ingress-group read
mod ingress_groups;
// q143 PR 3: one bucket's integrity setting, read and changed
mod bucket_integrity;
// S3.6 slice 2: a tenant user's create with its first S3 key (its end-to-end tests run over the System evaluate's store,
// `scc_session::evaluate_system_tests::tenant_user`)
pub(crate) mod tenant_user;
// S3.6 slice 3: one more S3 key of an existing tenant user (its end-to-end tests run over the same store,
// `scc_session::evaluate_system_tests::tenant_user_credential`)
pub(crate) mod tenant_user_credential;
// S3.6 slice 4: the revoke of one S3 key of a tenant user (its end-to-end tests run over the same store,
// `scc_session::evaluate_system_tests::tenant_user_credential_revoke`)
pub(crate) mod tenant_user_credential_revoke;
// S6.23 M9-2: the cluster membership read and declare
mod membership;
// S4.20 P1b-1: the generic provider operations (consumer read and ack, provider-owned records commit); crate-visible
// since P1b-3c2 for the trim-after-ack and intake end-to-end tests (`provider_records::mem_ops`)
pub(crate) mod provider_records;
// S4.20 P1b-2a: the product start's registration of the pinned outbox consumer (purpose 49)
pub(crate) mod consumer_register;
// test-clock slice (a): the production re-entry's test-clock frontier inspect and discard
mod test_clock_frontier;
// (SEAM-06 §3.15.5) the trusted-time policy's read and change
pub(crate) mod time_policy;
// test-clock slice (c): the development test clock's script set, read and clear (the sampler's tests drive it too)
pub(crate) mod test_clock_script;

#[cfg(test)]
mod tests;
// S4.13 slice 1: the CapabilityQuery answers
#[cfg(test)]
mod capability_tests;
