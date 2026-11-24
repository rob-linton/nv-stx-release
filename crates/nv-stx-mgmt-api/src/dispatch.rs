//! The bodies of contract family `nv-stx.mgmt-handler.v1` (SEAM-17 §3.2.1): [`DispatchRequest`] and
//! [`DispatchResponse`], first slice (KMS 2e (ii-a1); field numbers confirmed by the SEAM-17 owners, 13 November 2026).
//!
//! - **Schema.** `schemas/rpc/mgmt/v1/dispatch.proto` (package `nvstx.mgmt.dispatch.v1`). The prost mirrors are
//!   hand-written from it and held to it by the golden fixtures in `schemas/rpc/fixtures/mgmt-dispatch/v1/`, laid by
//!   `tools/fixture-ref/mgmt_dispatch.py` without a protobuf library (`tests/ct_mgt_80_dispatch_bodies.rs`; the
//!   CT-MGT-80 row is owed to the daily docs PR).
//! - **Fields.** Numbers follow §3.2.1's struct order. Declared: request 1-11 and response 1-3, 6 (KMS 2e (ii-a2)
//!   added request 3 authority, 4 principal, 9 idempotency and response 6 audit_ref, shapes ruled by nv-stx, 13 November
//!   2026). S4.18 B4 step 7 adds request 13 `development_epoch` (the agent's own mode, 0 = production); S4.18 B3a
//!   fills request 6 `path_params`; S5.8 slice 1 adds request 7 `query` (nv-stx3's ruling of 15 November 2026). The
//!   others (request 12 trace; response 4 location, 5 operation_id, 7 warnings) are defined by the slice that first
//!   fills each, at that number; prost skips them.
//! - **Who fills 3, 4, 9 and 14.** The agent, on the route's dispatch to its handler (14, `principal_state_generation`,
//!   only from a verified cluster session; 0 = absent). On an inner hop (a handler's `metadata.dispatch` REQUEST that
//!   the agent forwards to CP-019; the ruling of nv-stx6, nv-stx and the XO, 13 November 2026) the handler writes 4, 9
//!   and 14 and leaves 3 unset; the agent forwards the body byte for byte only after checking that 4 and 9 are present,
//!   non-empty and byte-equal to its own record of the open dispatch, and 14 equal to it (0 = 0 included); anything else
//!   is a protocol violation and nothing is forwarded ([`inner_hop_fields`]).
//! - **Target chain and path parameters.** `target_chain` is the authorization resource chain (SEAM-14 INV-AUZ-15):
//!   `[tenant]`, `[tenant, namespace]` or `[tenant, namespace, bucket]`, never deeper. A sub-resource of the bucket (a
//!   plugin binding) is not a scope: its ID travels in `path_params` as the path's canonical text, which the handler
//!   re-parses to its typed ID, and neither `path_params` nor `query` ever reaches an authorization evaluate.
//! - **Parameter bounds.** `path_params`: at most [`MAX_PATH_PARAMS`], each name once, a name matching
//!   `[a-z][a-z0-9_]{0,63}`, a value of 1..=[`MAX_PATH_PARAM_VALUE_BYTES`] visible ASCII bytes (0x21..=0x7E: no space)
//!   without `/`. `query`: at most [`MAX_PARAMS`], a name of 1..=[`MAX_PARAM_NAME_BYTES`] bytes, a value of at most
//!   [`MAX_PARAM_VALUE_BYTES`]. Any violation, in either field, is the one [`DispatchRefusal::PathParams`]
//!   ([`params_breach`] names the field and the bound). At an inner hop it is an agent defect, refused as
//!   `ERR_MALFORMED_MESSAGE` with a warn naming the field and the bound, never a value; only the agent's pre-send check
//!   answers `MGT_FIELD_INVALID` naming the field, never the value (nv-stx3's SEAM-17 rulings).
//! - **Checks.** [`decode_request`] and [`decode_response`] refuse an oversize encoding before decoding, then every
//!   field rule of the schema header. A refusal fails that one dispatch.
//!
//! No I/O.

use core::fmt;

use prost::Message as _;

/// `RequestId` length (SEAM-02 kind 0x0016, raw).
pub const REQUEST_ID_LEN: usize = 16;
/// Longest `operation`, in bytes.
pub const MAX_OPERATION_BYTES: usize = 128;
/// Largest request `body`: the default route request bound, 1 MiB (§3.3).
pub const MAX_REQUEST_BODY_BYTES: usize = 1 << 20;
/// Largest encoded `DispatchRequest`: the request bound plus 64 KiB for the other fields (§3.2.1 rule 2).
pub const MAX_REQUEST_ENCODED_BYTES: usize = (1 << 20) + (64 << 10);
/// Largest encoded `DispatchResponse`: the 4 MiB response cap plus 64 KiB (§3.2.1 rule 2).
pub const MAX_RESPONSE_ENCODED_BYTES: usize = (4 << 20) + (64 << 10);
/// Longest `target_chain`.
pub const MAX_TARGET_CHAIN: usize = 8;
/// (S5.8 slice 1) Most entries in `query`.
pub const MAX_PARAMS: usize = 16;
/// (S5.8 slice 1) Longest `query` `name`, in bytes (at least 1).
pub const MAX_PARAM_NAME_BYTES: usize = 64;
/// (S5.8 slice 1) Longest `query` `value`, in bytes.
pub const MAX_PARAM_VALUE_BYTES: usize = 1024;
/// Longest encoded `audit_ref` (SEAM-18 `AuditRef`: the bytes of SEAM-08 `AuditEvidence.persisted`, at most 128).
pub const MAX_AUDIT_REF_BYTES: usize = 128;
/// [`DispatchRequest::deadline_unix_ms`] of a caller that has no wall clock (XO ruling TT-A1): the handler's own cap
/// alone bounds it.
pub const DEADLINE_NO_WALL_CLOCK: u64 = u64::MAX;

/// The contract family these bodies belong to on `nvpv/1` (SEAM-16 §3.19.5, SEAM-17 §3.2.1): its ID and major.
pub const FAMILY_ID: &str = "nv-stx.mgmt-handler.v1";
/// [`FAMILY_ID`]'s major version.
pub const FAMILY_MAJOR: u32 = 1;
/// (KMS 2e (ii-a2)) The `DISPATCH` method of one routed request on [`FAMILY_ID`]: the body is a [`DispatchRequest`],
/// the result a [`DispatchResponse`]. The only method the agent dispatches on this family besides the host tick
/// (S5.8 slice 9 adds the closed internal [`METHOD_FRONTEND_CONFIG_INTERNAL`]).
pub const METHOD_ROUTE: u16 = 1;
/// (S5.8 slice 9; SEAM-14 owner ruling, nv-stx7, 20 Nov 2026 (S5.8 slice 9, option b)) The `DISPATCH` method of the
/// one closed internal operation, [`OPERATION_FRONTEND_CONFIG_INTERNAL`], which only the agent's frontend reconciler
/// sends on CP-023's `nvpv/1` session (authenticated by `SO_PEERCRED` as the agent's account). The body is a
/// [`DispatchRequest`] with field 3 (the agent's own cluster) and no principal, chain, parameter, query, key or body;
/// the result a [`DispatchResponse`]. It is in no route registry row and has no CLI verb; CP-023 refuses every other
/// operation on it, and refuses this operation on [`METHOD_ROUTE`].
/// Its number is `0x0010`, apart from the routed method and from the low numbers existing harnesses probe as unserved.
pub const METHOD_FRONTEND_CONFIG_INTERNAL: u16 = 0x0010;
/// (S5.8 slice 9) The one operation [`METHOD_FRONTEND_CONFIG_INTERNAL`] carries: the rendered HAProxy configuration of
/// this node's own `[frontend]` binding, `{text, digest, revision}`, read-only.
pub const OPERATION_FRONTEND_CONFIG_INTERNAL: &str = "ingress_group.frontend_config.internal";
/// (S4.20 P1b-2b) The operation of a host-driven tick's body on [`FAMILY_ID`]: the agent sends an encoded
/// [`DispatchRequest`] of this operation as the body of the family-independent tick method (`nv-stx-extension-api`'s
/// `provider_channel::METHOD_TICK`), with a fresh request ID, the provider instance's own service principal (no tenant
/// home), no target chain and no idempotency binding. Every nested `0x0101` the provider makes inside it carries that
/// request ID and principal; the agent relays only the per-installation granted tick operations.
pub const OPERATION_PROVIDER_TICK: &str = "provider.tick";
/// The family's one host method, `0x0101` `metadata.dispatch` (SEAM-16 §3.19.5), as an `nvpv/1` method number; the
/// SCC origin carries the same code ([`crate::scc::HOST_METHOD_METADATA_DISPATCH`]).
pub const METHOD_METADATA_DISPATCH: u16 = 0x0101;
/// (S4.18 B3a; XO GO and the SEAM-17/SEAM-16 owners, 14 November 2026) The family's second host method, `0x0102`
/// `repository.get`: CP-005 reads one object of its namespace's development-loopback repository through the agent and
/// storage. The agent lists it only on CP-005's session and only inside an open [`OPERATION_BACKUP_POLICY_VERIFY`]
/// dispatch; the SCC origin carries the same code ([`crate::scc::HOST_METHOD_REPOSITORY_GET`]).
pub const METHOD_REPOSITORY_GET: u16 = 0x0102;
/// The route operation inside whose dispatch [`METHOD_REPOSITORY_GET`] is served: the interim
/// `POST /v1/namespaces/{namespace_id}/backup-policies/{policy_id}/verify` row (S4.18 B3a, the XO and the SEAM-17
/// owners, 15 November 2026).
pub const OPERATION_BACKUP_POLICY_VERIFY: &str = "namespaces.backup_policies.verify";
/// (S4.18 B5, XO-approved 16 November 2026) The route operation of
/// `GET /v1/namespaces/{namespace_id}/backup-policies/{policy_id}`: CP-005 forwards exactly one
/// [`OPERATION_BACKUP_POLICY_GET`] and answers its public fields. The second dispatch inside which the agent relays
/// that read; it never lists [`METHOD_REPOSITORY_GET`].
pub const OPERATION_BACKUP_POLICY_GET_ROUTE: &str = "namespaces.backup_policies.get";
/// Most [`DispatchRequest::path_params`] entries.
pub const MAX_PATH_PARAMS: usize = 8;
/// Longest [`PathParam::name`], in bytes.
pub const MAX_PATH_PARAM_NAME_BYTES: usize = 64;
/// Longest [`PathParam::value`], in bytes.
pub const MAX_PATH_PARAM_VALUE_BYTES: usize = 128;
/// The operation of a [`METHOD_REPOSITORY_GET`] request's `DispatchRequest`.
pub const OPERATION_REPOSITORY_GET: &str = "backup.repository.get";
/// (S4.18 B3a; nv-stx's CP-005 verify-ids ruling (A), 15 November 2026) The one [`METHOD_METADATA_DISPATCH`] operation
/// the agent relays inside an open [`OPERATION_BACKUP_POLICY_VERIFY`] or (S4.18 B5) [`OPERATION_BACKUP_POLICY_GET_ROUTE`]
/// dispatch, and only there: storage's read-only, owner-checked answer naming the policy's `dest_id`, `repository_id`
/// and public destination profile.
pub const OPERATION_BACKUP_POLICY_GET: &str = "metadata.backup_policy.get";
/// (S4.18 T2-1d-3b) `POST /v1/namespaces/{namespace_id}/backups`: an on-demand checkpoint of one policy.
pub const OPERATION_BACKUPS_CREATE: &str = "namespaces.backups.create";
/// (S4.18 T2-1d-3b) `GET /v1/namespaces/{namespace_id}/backups/{checkpoint_id}`: one checkpoint's state.
pub const OPERATION_BACKUPS_GET: &str = "namespaces.backups.get";
/// (S4.18 T2-1d-3b) The one [`METHOD_METADATA_DISPATCH`] operation the agent relays inside an open
/// [`OPERATION_BACKUPS_CREATE`] dispatch, and only there: storage's kernel opens the policy's checkpoint ticket.
pub const OPERATION_BACKUP_OPEN: &str = "metadata.backup.open";
/// (S4.18 T2-1d-3b) The one [`METHOD_METADATA_DISPATCH`] operation the agent relays inside an open
/// [`OPERATION_BACKUPS_GET`] dispatch, and only there: storage's read-only, owner-checked checkpoint read.
pub const OPERATION_BACKUP_GET: &str = "metadata.backup.get";
/// (S4.18 T4-1c) `POST /v1/namespaces/{namespace_id}/restores`: plan a restore of one of the namespace's checkpoints.
pub const OPERATION_RESTORES_CREATE: &str = "namespaces.restores.create";
/// (S4.18 T4-1c) `GET /v1/namespaces/{namespace_id}/restores/{restore_id}`: one restore's state.
pub const OPERATION_RESTORES_GET: &str = "namespaces.restores.get";
/// (S4.18 T4-1c) `POST /v1/namespaces/{namespace_id}/restores/{restore_id}/abort`: abort a non-terminal restore.
pub const OPERATION_RESTORES_ABORT: &str = "namespaces.restores.abort";
/// (S4.18 T4-1c) The one [`METHOD_METADATA_DISPATCH`] operation the agent relays inside an open
/// [`OPERATION_RESTORES_CREATE`] dispatch, and only there: storage reads the three repository objects, the kernel plans
/// and CP-019 writes the record `Planned` or `Failed` in one transaction.
pub const OPERATION_RESTORE_CREATE: &str = "metadata.restore.create";
/// (S4.18 T4-1c) The one [`METHOD_METADATA_DISPATCH`] operation the agent relays inside an open
/// [`OPERATION_RESTORES_GET`] dispatch, and only there: storage's read-only, owner-checked restore read.
pub const OPERATION_RESTORE_GET: &str = "metadata.restore.get";
/// (S4.18 T4-1c) The one [`METHOD_METADATA_DISPATCH`] operation the agent relays inside an open
/// [`OPERATION_RESTORES_ABORT`] dispatch, and only there: CP-019 moves the restore to `Aborted`.
pub const OPERATION_RESTORE_ABORT: &str = "metadata.restore.abort";
/// (S4.18 T4-2) `POST /v1/namespaces/{namespace_id}/restores/{restore_id}/validate`: re-check a planned restore (V1-V6)
/// and move it to `Validated` or `Failed`.
pub const OPERATION_RESTORES_VALIDATE: &str = "namespaces.restores.validate";
/// (S4.18 T4-2) `POST /v1/namespaces/{namespace_id}/restores/{restore_id}/start`: move a validated restore to `Staging`
/// at stage generation 1, or resume a staging one at the next generation.
pub const OPERATION_RESTORES_START: &str = "namespaces.restores.start";
/// (S4.18 T4-2) The one [`METHOD_METADATA_DISPATCH`] operation the agent relays inside an open
/// [`OPERATION_RESTORES_VALIDATE`] dispatch, and only there: storage re-reads the three repository objects, the kernel
/// validates and CP-019 writes the record `Validated` or `Failed` in one transaction.
pub const OPERATION_RESTORE_VALIDATE: &str = "metadata.restore.validate";
/// (S4.18 T4-2) The one [`METHOD_METADATA_DISPATCH`] operation the agent relays inside an open
/// [`OPERATION_RESTORES_START`] dispatch, and only there: CP-019 moves the restore to `Staging` at the next stage
/// generation.
pub const OPERATION_RESTORE_START: &str = "metadata.restore.start";

/// (S4.18 T5-1) `POST /v1/namespaces/{namespace_id}/backups/{checkpoint_id}/export`: a logical export of the
/// namespace's current objects, naming an accepted checkpoint as its provenance.
pub const OPERATION_BACKUPS_EXPORT: &str = "namespaces.backups.export";
/// (S4.18 T5-1) `GET /v1/namespaces/{namespace_id}/backups/{checkpoint_id}/exports/{export_id}`: one export's state.
pub const OPERATION_BACKUPS_EXPORTS_GET: &str = "namespaces.backups.exports.get";
/// (S4.18 T5-1) The one [`METHOD_METADATA_DISPATCH`] operation the agent relays inside an open
/// [`OPERATION_BACKUPS_EXPORT`] dispatch, and only there: storage's kernel opens the export.
pub const OPERATION_BACKUP_EXPORT: &str = "metadata.backup.export";
/// (S4.18 T5-1) The one [`METHOD_METADATA_DISPATCH`] operation the agent relays inside an open
/// [`OPERATION_BACKUPS_EXPORTS_GET`] dispatch, and only there: storage's read-only, owner-checked export read.
pub const OPERATION_BACKUP_EXPORT_GET: &str = "metadata.backup.export_get";

/// (S4.18 T5-2) `POST /v1/namespaces/{namespace_id}/imports`: an operator-directed import of an export package into
/// this (the destination) namespace (SEAM-24 §3.16, §3.18; SEAM-17 §3.20).
pub const OPERATION_IMPORTS_CREATE: &str = "namespaces.imports.create";
/// (S4.18 T5-2) `GET /v1/namespaces/{namespace_id}/imports/{import_id}`: one import's state.
pub const OPERATION_IMPORTS_GET: &str = "namespaces.imports.get";
/// (S4.18 T5-2) The one [`METHOD_METADATA_DISPATCH`] operation the agent relays inside an open
/// [`OPERATION_IMPORTS_CREATE`] dispatch, and only there: the destination kernel's `ImportAdmission` (I1-I5) and the
/// import record.
pub const OPERATION_IMPORT_ADMIT: &str = "metadata.import.admit";
/// (S4.18 T5-2) The one [`METHOD_METADATA_DISPATCH`] operation the agent relays inside an open
/// [`OPERATION_IMPORTS_GET`] dispatch, and only there: storage's read-only, owner-checked import read.
pub const OPERATION_IMPORT_GET: &str = "metadata.import.get";

/// The route operations whose open dispatch admits exactly one inner [`METHOD_METADATA_DISPATCH`] operation, and that
/// inner operation, which is relayed inside no other dispatch (nv-stx's CP-005 verify-ids ruling, condition 3, for the
/// verify, and S4.18 B5 for the policy get; S4.18 T2-1d-3b for the two backup routes; S4.18 T4-1c for the three
/// restore routes; S4.18 T5-1 for the two export routes; S4.18 T5-2 for the two import routes; S4.18 T4-2 for the
/// restore validate and start).
pub const BOUND_INNER_OPERATIONS: &[(&str, &str)] = &[
    (OPERATION_BACKUP_POLICY_VERIFY, OPERATION_BACKUP_POLICY_GET),
    (
        OPERATION_BACKUP_POLICY_GET_ROUTE,
        OPERATION_BACKUP_POLICY_GET,
    ),
    (OPERATION_BACKUPS_CREATE, OPERATION_BACKUP_OPEN),
    (OPERATION_BACKUPS_GET, OPERATION_BACKUP_GET),
    (OPERATION_RESTORES_CREATE, OPERATION_RESTORE_CREATE),
    (OPERATION_RESTORES_GET, OPERATION_RESTORE_GET),
    (OPERATION_RESTORES_ABORT, OPERATION_RESTORE_ABORT),
    (OPERATION_RESTORES_VALIDATE, OPERATION_RESTORE_VALIDATE),
    (OPERATION_RESTORES_START, OPERATION_RESTORE_START),
    (OPERATION_BACKUPS_EXPORT, OPERATION_BACKUP_EXPORT),
    (OPERATION_BACKUPS_EXPORTS_GET, OPERATION_BACKUP_EXPORT_GET),
    (OPERATION_IMPORTS_CREATE, OPERATION_IMPORT_ADMIT),
    (OPERATION_IMPORTS_GET, OPERATION_IMPORT_GET),
];
/// (S4.18 T4-1c; nv-stx3's SEAM-17 condition (a)) The restore create's body bound, in bytes: the registry row's
/// `max_bytes`, which CP-005 also checks before it parses the body.
pub const RESTORE_CREATE_MAX_BODY_BYTES: usize = 1024;

/// (S4.10b2-1b) The key-domain registration's pre-KMS check: the first of the two [`METHOD_METADATA_DISPATCH`]
/// operations CP-023 sends inside an open `namespaces.keys.security_domains.register` dispatch.
pub const OPERATION_SDR_CHECK: &str = "metadata.security_domain_registration.check";
/// (S4.10b2-1b) The key-domain registration's record, sent only after the check answered 204 and the KMS `STATUS_OK`.
pub const OPERATION_SDR_RECORD: &str = "metadata.security_domain_registration.record";
/// (S4.10b2-1b) The inner operations only the agent's key-route relay (`keys_dispatch`) admits, in its own order
/// (check, then record); [`inner_operation_allowed`] refuses them inside every dispatch.
pub const KEY_ROUTE_INNER_OPERATIONS: &[&str] = &[OPERATION_SDR_CHECK, OPERATION_SDR_RECORD];

/// Whether a nested [`METHOD_METADATA_DISPATCH`] naming `inner` may be relayed inside an open dispatch of `outer`
/// ([`BOUND_INNER_OPERATIONS`]): inside a bound route only its own inner operation; a bound inner operation inside no
/// other route; (S4.10b2-1b) a [`KEY_ROUTE_INNER_OPERATIONS`] operation never (the key route relays it itself); every
/// other pair is the allowlists' to judge.
#[must_use]
pub fn inner_operation_allowed(outer: &str, inner: &str) -> bool {
    // SEAM-16 INV-EXT-80: (S4.10b2-1b) the registration's check and record reach storage only through the key route's
    // own relay, never inside another product dispatch
    if KEY_ROUTE_INNER_OPERATIONS.contains(&inner) {
        return false;
    }
    match BOUND_INNER_OPERATIONS.iter().find(|(o, _)| *o == outer) {
        Some((_, own)) => *own == inner,
        None => !BOUND_INNER_OPERATIONS.iter().any(|(_, i)| *i == inner),
    }
}
/// The longest repository-relative key a [`METHOD_REPOSITORY_GET`] request may name, in bytes.
pub const REPOSITORY_GET_MAX_KEY_BYTES: usize = 512;
/// The largest reply [`METHOD_REPOSITORY_GET`] carries whole: the `nvpv/1` default `max_body`, 256 KiB (no
/// `BODY_FOLLOWS` on main); a larger object is `ERR_LIMIT_EXCEEDED` before any body byte, never truncated.
pub const REPOSITORY_GET_MAX_REPLY_BYTES: usize = 256 << 10;

/// One dispatched management request, host → handler (`nvstx.mgmt.dispatch.v1.DispatchRequest`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct DispatchRequest {
    /// SEAM-02 `RequestId`: 16 raw bytes, not all zero.
    #[prost(bytes = "vec", tag = "1")]
    pub request_id: Vec<u8>,
    /// The `OperationName` (§3.2 spelling).
    #[prost(string, tag = "2")]
    pub operation: String,
    /// The authority of the listener that accepted the route (agent → handler only; an inner hop leaves it unset).
    #[prost(message, optional, tag = "3")]
    pub authority: Option<AuthorityScope>,
    /// The caller, as the authentication broker derived it (SEAM-14), never from the body. The agent fills it on the
    /// route's dispatch and copies it onto an inner hop it forwards for that dispatch; a handler never sets it.
    #[prost(message, optional, tag = "4")]
    pub principal: Option<PrincipalContext>,
    /// The parsed path scopes, outermost first: the authorization resource chain (module docs).
    #[prost(message, repeated, tag = "5")]
    pub target_chain: Vec<ScopeRef>,
    /// (S4.18 B3a, the first slice to fill field 6) The route's path parameters that `target_chain` does not carry, in
    /// template order (`policy_id` of the backup-policy verify row): the template's own names, the request's values as
    /// matched, never parsed by the agent. Filled by the agent only; an inner hop carries none unless its method says so.
    #[prost(message, repeated, tag = "6")]
    pub path_params: Vec<PathParam>,
    /// (S5.8 slice 1, nv-stx3's SEAM-17 ruling of 15 November 2026) The route's query parameters, validated by the
    /// agent against the row's query schema, in request order; at most [`MAX_PARAMS`], each per [`check_params`]. The
    /// handler re-validates each value it reads.
    #[prost(message, repeated, tag = "7")]
    pub query: Vec<PathParam>,
    /// The request's `If-Match` revision, when it carried one.
    #[prost(uint64, optional, tag = "8")]
    pub if_match: Option<u64>,
    /// The route's idempotency binding (§3.6), when the route takes an `Idempotency-Key`: filled by the agent like
    /// `principal`.
    #[prost(message, optional, tag = "9")]
    pub idempotency: Option<IdempotencyBinding>,
    /// The request's JSON body.
    #[prost(bytes = "vec", tag = "10")]
    pub body: Vec<u8>,
    /// The deadline, Unix milliseconds; not 0. [`DEADLINE_NO_WALL_CLOCK`] (`u64::MAX`) is the sentinel of a caller with
    /// no wall clock (the agent's `internal.auz.session_resolve`, XO ruling TT-A1): no special case anywhere, since every
    /// handler clamps any deadline to its own `now + cap` (storage's 5 s), and the caller bounds the wait on its own
    /// monotonic clock (the agent's 4 s).
    #[prost(uint64, tag = "11")]
    pub deadline_unix_ms: u64,
    /// (S4.18 B4 step 7, the plan's development-mode answer) SEAM-02 `DevelopmentEpoch` of the node whose agent
    /// accepted the route, when that node is in development mode; 0 = production (or not stated). Filled by the agent
    /// only, from its own persisted mode state, never from the request. A handler may refuse a development-only input
    /// (CP-005's `development_loopback` destination) when it is 0; it is never authority on its own: storage still
    /// judges development from its own configuration. An inner hop leaves it 0 (storage never reads it).
    #[prost(uint64, tag = "13")]
    pub development_epoch: u64,
    /// (KMS 2e (ii-a2), nv-stx's SEAM-17/SEAM-02 ruling of 14 November 2026) The `state_generation` of the caller's
    /// Principal `0x04` row at which its cluster session was issued and verified; 0 = absent. The agent fills it only
    /// from a verified cluster session; an inner hop carries the open dispatch's value unchanged.
    #[prost(uint64, tag = "14")]
    pub principal_state_generation: u64,
    /// (S4.14 keys-list e2e; nv-stx's SEAM-17 ruling R1 and nv-stx6's SEAM-16 ruling R1b, 16 November 2026) The KMS
    /// hop of a cluster key route: the op, its exact body and the SEAM-14 `KmsAdminAssertion` storage minted for it on
    /// the route's `internal.auz.evaluate` ALLOW. Set only by the agent, only from that ALLOW for the same request and
    /// route, never from the HTTP body; a handler never sets it and an inner hop carries none. CP-023 refuses it on any
    /// other route and refuses a key route without it. Opaque: its `Debug` shows lengths only, and it is never logged.
    #[prost(message, optional, tag = "15")]
    pub kms_admin: Option<KmsAdminHop>,
    /// (S4.20 P3; the XO's InvoiceId lend ruling of 23 November 2026, the provider tick's `lent_ids` on a route) The
    /// IDs the agent's kernel drew for this dispatch alone and lends to the handler, per the agent's static route lend
    /// table (the invoice draft: exactly one SEAM-02 `InvoiceId` 0x0095). Filled by the agent only, never from the
    /// request; a handler never sets it and an inner hop carries none (the agent refuses one). An unused ID is dropped.
    #[prost(message, repeated, tag = "16")]
    pub lent_ids: Vec<LentIds>,
}

/// (S4.20 P3) `nvstx.mgmt.dispatch.v1.LentIds`: one kind's IDs lent to one dispatch ([`DispatchRequest::lent_ids`]).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct LentIds {
    /// The SEAM-02 ID kind code.
    #[prost(uint32, tag = "1")]
    pub kind: u32,
    /// The IDs, 16 bytes each.
    #[prost(bytes = "vec", repeated, tag = "2")]
    pub ids: Vec<Vec<u8>>,
}

impl DispatchRequest {
    /// (S4.20 P3) The one ID of `kind` this dispatch was lent, when exactly one was: `None` for none, several, or an ID
    /// that is not 16 bytes.
    #[must_use]
    pub fn lent_one(&self, kind: u32) -> Option<[u8; 16]> {
        let mut of = self.lent_ids.iter().filter(|l| l.kind == kind);
        let (Some(set), None) = (of.next(), of.next()) else {
            return None;
        };
        match set.ids.as_slice() {
            [one] => <[u8; 16]>::try_from(one.as_slice()).ok(),
            _ => None,
        }
    }
}

/// (S4.14) The largest [`KmsAdminHop::op_body`]: SEAM-22 `nv_stx_kms_proto::admin::MAX_OP_BODY` (CP-023's tests hold
/// the two equal; this crate links no KMS crate).
pub const MAX_KMS_OP_BODY: usize = 4_096;
/// (S4.14) The largest [`KmsAdminHop::authorization_assertion`]: SEAM-22 `nv_stx_kms_proto::admin::MAX_ASSERTION`.
pub const MAX_KMS_ASSERTION: usize = 8_192;

/// (S4.14) `nvstx.mgmt.dispatch.v1.KmsAdminHop`: what CP-023 needs to build one `KmsAdminRequest` it cannot evaluate
/// itself (providers never call `internal.auz.evaluate`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct KmsAdminHop {
    /// The SEAM-22 §3.19 op code the assertion binds.
    #[prost(uint32, tag = "1")]
    pub kms_op: u32,
    /// The op's body, exactly the bytes whose SHA-256 the assertion binds.
    #[prost(bytes = "vec", tag = "2")]
    pub op_body: Vec<u8>,
    /// The `KmsAdminAssertion` (untagged COSE_Sign1), opaque.
    #[prost(bytes = "vec", tag = "3")]
    pub authorization_assertion: Vec<u8>,
}

impl fmt::Debug for KmsAdminHop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // SEAM-14 INV-AUZ-42: lengths only, never the assertion's or the body's bytes
        f.debug_struct("KmsAdminHop")
            .field("kms_op", &format_args!("{:#06x}", self.kms_op))
            .field("op_body_len", &self.op_body.len())
            .field("assertion_len", &self.authorization_assertion.len())
            .finish()
    }
}

impl KmsAdminHop {
    /// Whether the hop keeps its bounds: a non-zero op that fits a `u16`, a non-empty body of at most
    /// [`MAX_KMS_OP_BODY`] bytes and a non-empty assertion of at most [`MAX_KMS_ASSERTION`] bytes.
    #[must_use]
    pub fn within_bounds(&self) -> bool {
        (1..=0xFFFF).contains(&self.kms_op)
            && (1..=MAX_KMS_OP_BODY).contains(&self.op_body.len())
            && (1..=MAX_KMS_ASSERTION).contains(&self.authorization_assertion.len())
    }
}

impl fmt::Debug for DispatchRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DispatchRequest")
            .field("operation", &self.operation)
            .field("authority", &self.authority)
            .field("principal", &self.principal)
            .field("target_chain", &self.target_chain)
            .field("path_params", &self.path_params)
            .field("query", &format_args!("<{} parameters>", self.query.len()))
            .field("if_match", &self.if_match)
            .field("idempotency", &self.idempotency)
            .field("body", &format_args!("<{} bytes>", self.body.len()))
            .field("deadline_unix_ms", &self.deadline_unix_ms)
            .field("development_epoch", &self.development_epoch)
            .field(
                "principal_state_generation",
                &self.principal_state_generation,
            )
            .field("kms_admin", &self.kms_admin)
            .field("lent_ids", &format_args!("<{} kinds>", self.lent_ids.len()))
            .finish_non_exhaustive()
    }
}

/// One path parameter outside the target chain (`nvstx.mgmt.dispatch.v1.PathParam`; S4.18 B3a), and (S5.8 slice 1) one
/// query parameter of field 7, under that field's bounds ([`check_params`]).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PathParam {
    /// The template's parameter name (`snake_case`, 1 to [`MAX_PATH_PARAM_NAME_BYTES`] bytes).
    #[prost(string, tag = "1")]
    pub name: String,
    /// The matched path segment (1 to [`MAX_PATH_PARAM_VALUE_BYTES`] bytes of printable ASCII other than `/`).
    #[prost(string, tag = "2")]
    pub value: String,
}

impl DispatchRequest {
    /// The value of path parameter `name`, if the request carries it.
    #[must_use]
    pub fn path_param(&self, name: &str) -> Option<&str> {
        self.path_params
            .iter()
            .find(|p| p.name == name)
            .map(|p| p.value.as_str())
    }
}

/// One parsed path scope (`nvstx.mgmt.dispatch.v1.ScopeRef`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ScopeRef {
    /// [`ScopeKind`] as its wire value; 0 is refused.
    #[prost(enumeration = "ScopeKind", tag = "1")]
    pub kind: i32,
    /// The scope's 16-byte ID, not all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub id: Vec<u8>,
}

/// An authority (`nvstx.mgmt.dispatch.v1.AuthorityScope`; SEAM-02 `AuthorityScope`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct AuthorityScope {
    /// [`AuthorityKind`] as its wire value (SEAM-02 `AuthorityScope::wire_value`); 0 is refused.
    #[prost(enumeration = "AuthorityKind", tag = "1")]
    pub kind: i32,
    /// The node, cluster or console ID: 16 bytes, not all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub id: Vec<u8>,
}

/// `nvstx.mgmt.dispatch.v1.AuthorityKind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum AuthorityKind {
    /// 0: refused.
    Unspecified = 0,
    /// A node.
    Node = 1,
    /// A cluster.
    Cluster = 2,
    /// A console.
    Console = 3,
}

/// The caller (`nvstx.mgmt.dispatch.v1.PrincipalContext`): every field of SEAM-02 `PrincipalContext`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct PrincipalContext {
    /// The `PrincipalId`: 16 bytes, not all zero.
    #[prost(bytes = "vec", tag = "1")]
    pub principal_id: Vec<u8>,
    /// [`PrincipalKind`] as its wire value (SEAM-02 `PrincipalKind`'s DM-CBE code); 0 is refused.
    #[prost(enumeration = "PrincipalKind", tag = "2")]
    pub kind: i32,
    /// The home tenant's ID (16 bytes, not all zero), or empty for a system principal.
    #[prost(bytes = "vec", tag = "3")]
    pub home_tenant_id: Vec<u8>,
    /// The credential's `CredentialId`: 16 bytes, not all zero.
    #[prost(bytes = "vec", tag = "4")]
    pub credential_id: Vec<u8>,
    /// The credential's `CredentialGeneration`: not 0.
    #[prost(uint64, tag = "5")]
    pub credential_generation: u64,
    /// The authority the principal's session belongs to; required, and equal to the request's `authority` when both
    /// are set.
    #[prost(message, optional, tag = "6")]
    pub authority: Option<AuthorityScope>,
}

/// `nvstx.mgmt.dispatch.v1.PrincipalKind`: SEAM-02 `PrincipalKind`, same codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum PrincipalKind {
    /// 0: refused.
    Unspecified = 0,
    /// `LocalUser`.
    LocalUser = 1,
    /// `ServiceAccount`.
    ServiceAccount = 2,
    /// `MappedExternal`.
    MappedExternal = 3,
    /// `ServiceIdentity`.
    ServiceIdentity = 4,
    /// `NodeMaintenance`.
    NodeMaintenance = 5,
    /// `ExtensionJob`.
    ExtensionJob = 6,
}

/// The route's idempotency binding (`nvstx.mgmt.dispatch.v1.IdempotencyBinding`; §3.6, SEAM-20 §3.16). Never the
/// `Idempotency-Key` itself: its fingerprint, and the binding digest the record compares.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct IdempotencyBinding {
    /// SEAM-20 `key_fingerprint`: exactly 8 bytes.
    #[prost(bytes = "vec", tag = "1")]
    pub key_fingerprint: Vec<u8>,
    /// SEAM-20 `binding_digest`: exactly 32 bytes, not all zero.
    #[prost(bytes = "vec", tag = "2")]
    pub binding_digest: Vec<u8>,
    /// SEAM-18 `idempotency_digest`, SHA-256(principal_id ‖ Idempotency-Key): empty, or exactly 32 bytes. Filled by
    /// the agent only; copied into the audit event verbatim, never a deduplication key or an authority input.
    #[prost(bytes = "vec", tag = "3")]
    pub actor_key_digest: Vec<u8>,
}

impl AuthorityScope {
    /// The wire form of `a`.
    #[must_use]
    pub fn from_domain(a: &nv_stx_types::principal::AuthorityScope) -> Self {
        use nv_stx_types::principal::AuthorityScope as A;
        let (kind, id) = match a {
            A::Node(n) => (AuthorityKind::Node, *n.as_bytes()),
            A::Cluster(c) => (AuthorityKind::Cluster, *c.as_bytes()),
            A::Console(c) => (AuthorityKind::Console, *c.as_bytes()),
        };
        Self {
            kind: kind as i32,
            id: id.to_vec(),
        }
    }

    /// The SEAM-02 value, or `None` for a kind of 0 or unknown, or a malformed ID.
    #[must_use]
    pub fn to_domain(&self) -> Option<nv_stx_types::principal::AuthorityScope> {
        use nv_stx_types::id::{ClusterId, ConsoleId, NodeId};
        use nv_stx_types::principal::AuthorityScope as A;
        let id = <[u8; 16]>::try_from(self.id.as_slice()).ok()?;
        match AuthorityKind::try_from(self.kind).ok()? {
            AuthorityKind::Node => NodeId::from_bytes(id).ok().map(A::Node),
            AuthorityKind::Cluster => ClusterId::from_bytes(id).ok().map(A::Cluster),
            AuthorityKind::Console => ConsoleId::from_bytes(id).ok().map(A::Console),
            AuthorityKind::Unspecified => None,
        }
    }
}

impl PrincipalContext {
    /// The wire form of `p`.
    #[must_use]
    pub fn from_domain(p: &nv_stx_types::principal::PrincipalContext) -> Self {
        use nv_stx_types::principal::{PrincipalHome, PrincipalKind as K};
        let kind = match p.kind {
            K::LocalUser => PrincipalKind::LocalUser,
            K::ServiceAccount => PrincipalKind::ServiceAccount,
            K::MappedExternal => PrincipalKind::MappedExternal,
            K::ServiceIdentity => PrincipalKind::ServiceIdentity,
            K::NodeMaintenance => PrincipalKind::NodeMaintenance,
            K::ExtensionJob => PrincipalKind::ExtensionJob,
            // SEAM-02 INV-DM-42: (S4.18 T2-1c) the backup writer has no wire code: `Unspecified`, which `to_domain`
            // refuses, so a dispatch can never present it
            K::BackupWriter => PrincipalKind::Unspecified,
        };
        Self {
            principal_id: p.principal.as_bytes().to_vec(),
            kind: kind as i32,
            home_tenant_id: match p.home {
                PrincipalHome::System => Vec::new(),
                PrincipalHome::Tenant(t) => t.as_bytes().to_vec(),
            },
            credential_id: p.credential.id.as_bytes().to_vec(),
            credential_generation: p.credential.generation.get(),
            authority: Some(AuthorityScope::from_domain(&p.authority)),
        }
    }

    /// The SEAM-02 value, or `None` when any field breaks its rule.
    #[must_use]
    pub fn to_domain(&self) -> Option<nv_stx_types::principal::PrincipalContext> {
        use nv_stx_types::generation::CredentialGeneration;
        use nv_stx_types::id::{CredentialId, PrincipalId, TenantId};
        use nv_stx_types::principal::{CredentialRef, PrincipalHome, PrincipalKind as K};
        let id16 = |b: &[u8]| <[u8; 16]>::try_from(b).ok();
        let kind = match PrincipalKind::try_from(self.kind).ok()? {
            PrincipalKind::LocalUser => K::LocalUser,
            PrincipalKind::ServiceAccount => K::ServiceAccount,
            PrincipalKind::MappedExternal => K::MappedExternal,
            PrincipalKind::ServiceIdentity => K::ServiceIdentity,
            PrincipalKind::NodeMaintenance => K::NodeMaintenance,
            PrincipalKind::ExtensionJob => K::ExtensionJob,
            PrincipalKind::Unspecified => return None,
        };
        let home = if self.home_tenant_id.is_empty() {
            PrincipalHome::System
        } else {
            PrincipalHome::Tenant(TenantId::from_bytes(id16(&self.home_tenant_id)?).ok()?)
        };
        Some(nv_stx_types::principal::PrincipalContext {
            principal: PrincipalId::from_bytes(id16(&self.principal_id)?).ok()?,
            kind,
            home,
            credential: CredentialRef {
                id: CredentialId::from_bytes(id16(&self.credential_id)?).ok()?,
                generation: CredentialGeneration::new(self.credential_generation)?,
            },
            authority: self.authority.as_ref()?.to_domain()?,
        })
    }
}

impl IdempotencyBinding {
    /// The 8-byte key fingerprint, or `None` when the binding breaks a rule.
    #[must_use]
    pub fn fingerprint(&self) -> Option<[u8; 8]> {
        let fp = <[u8; 8]>::try_from(self.key_fingerprint.as_slice()).ok()?;
        (self.binding_digest.len() == 32 && self.binding_digest.iter().any(|b| *b != 0))
            .then_some(fp)
    }

    /// `actor_key_digest` is absent or exactly 32 bytes.
    #[must_use]
    pub fn actor_key_digest_ok(&self) -> bool {
        matches!(self.actor_key_digest.len(), 0 | 32)
    }

    /// The 32-byte `actor_key_digest` when present and well formed.
    #[must_use]
    pub fn actor_key_digest(&self) -> Option<[u8; 32]> {
        <[u8; 32]>::try_from(self.actor_key_digest.as_slice()).ok()
    }
}

/// `nvstx.mgmt.dispatch.v1.ScopeKind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum ScopeKind {
    /// 0: refused.
    Unspecified = 0,
    /// A tenant (`tn_`).
    Tenant = 1,
    /// A namespace (`ns_`).
    Namespace = 2,
    /// A bucket (`bk_`), only as the last entry of `[tenant, namespace, bucket]` (S2.7 task 3). A sub-resource of the
    /// bucket is no scope kind: its ID is a `path_params` entry (nv-stx3's SEAM-17 ruling of 16 November 2026).
    Bucket = 3,
    /// S5.8, nv-stx3 SEAM-17 ruling (15 November 2026; System = 4 in the ruling change of 16 November, Bucket = 3 in
    /// #2394): the cluster's system scope; its id is the cluster ID.
    System = 4,
    /// (S6.23 M9-2) The session's cluster (`cl_`): the `S/membership` rows' one-element chain (R17).
    Cluster = 5,
}

/// The handler's answer, handler → host (`nvstx.mgmt.dispatch.v1.DispatchResponse`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct DispatchResponse {
    /// HTTP status, 100..=599.
    #[prost(uint32, tag = "1")]
    pub status: u32,
    /// JSON resource, page or problem document.
    #[prost(bytes = "vec", tag = "2")]
    pub body: Vec<u8>,
    /// The resource's revision for the `ETag`, when it has one.
    #[prost(uint64, optional, tag = "3")]
    pub etag_revision: Option<u64>,
    /// The encoded SEAM-18 `AuditRef` of the audit record the mutation committed (INV-MGT-12), at most
    /// [`MAX_AUDIT_REF_BYTES`]; empty when there is none. Checked where the route answers ([`check_route_audit`]).
    #[prost(bytes = "vec", tag = "6")]
    pub audit_ref: Vec<u8>,
}

impl fmt::Debug for DispatchResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DispatchResponse")
            .field("status", &self.status)
            .field("body", &format_args!("<{} bytes>", self.body.len()))
            .field("etag_revision", &self.etag_revision)
            .field(
                "audit_ref",
                &format_args!("<{} bytes>", self.audit_ref.len()),
            )
            .finish()
    }
}

/// Why a dispatch body was refused. Carries no body byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DispatchRefusal {
    /// The encoding exceeds its bound; nothing was decoded.
    Oversize {
        /// The encoding's length.
        len: usize,
        /// The bound.
        max: usize,
    },
    /// The bytes are not a valid encoding.
    Malformed,
    /// `request_id` is not 16 bytes, or is all zero.
    RequestId,
    /// `operation` is empty, too long or not §3.2 spelling.
    Operation,
    /// A `target_chain` entry has kind 0 or unknown, or a malformed ID, or the chain is too long.
    TargetChain,
    /// `body` exceeds [`MAX_REQUEST_BODY_BYTES`].
    BodyTooLarge,
    /// `deadline_unix_ms` is 0.
    Deadline,
    /// `status` is outside 100..=599.
    Status,
    /// `authority` has kind 0 or unknown, or a malformed ID.
    Authority,
    /// `principal` breaks a field rule, or its authority differs from the request's.
    Principal,
    /// `idempotency` has a fingerprint other than 8 bytes, or a digest other than 32 bytes or all zero.
    Idempotency,
    /// `audit_ref` exceeds [`MAX_AUDIT_REF_BYTES`].
    AuditRef,
    /// (S4.18 B3a) `path_params` holds more than [`MAX_PATH_PARAMS`] entries, a repeated name, or an entry breaking
    /// field 6's rules; (S5.8 slice 1) or `query` breaks field 7's ([`check_params`]; [`ParamsField`] names which).
    PathParams,
}

impl fmt::Display for DispatchRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Oversize { len, max } => write!(f, "dispatch body of {len} bytes exceeds {max}"),
            Self::Malformed => f.write_str("dispatch body is not a valid encoding"),
            Self::RequestId => f.write_str("dispatch request_id is malformed"),
            Self::Operation => f.write_str("dispatch operation is malformed"),
            Self::TargetChain => f.write_str("dispatch target_chain is malformed"),
            Self::BodyTooLarge => write!(f, "dispatch body exceeds {MAX_REQUEST_BODY_BYTES} bytes"),
            Self::Deadline => f.write_str("dispatch deadline is 0"),
            Self::Status => f.write_str("dispatch status is outside 100..=599"),
            Self::Authority => f.write_str("dispatch authority is malformed"),
            Self::Principal => f.write_str("dispatch principal is malformed"),
            Self::Idempotency => f.write_str("dispatch idempotency binding is malformed"),
            Self::AuditRef => write!(f, "dispatch audit_ref exceeds {MAX_AUDIT_REF_BYTES} bytes"),
            Self::PathParams => f.write_str("dispatch path_params are malformed"),
        }
    }
}

impl std::error::Error for DispatchRefusal {}

/// Whether `s` is a §3.2 operation name: 2 or more dot-separated segments of `[a-z0-9_]`, each non-empty, at most
/// [`MAX_OPERATION_BYTES`] bytes in all.
#[must_use]
pub fn is_operation_name(s: &str) -> bool {
    s.len() <= MAX_OPERATION_BYTES
        && s.split('.').count() >= 2
        && s.split('.').all(|seg| {
            !seg.is_empty()
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        })
}

fn id_ok(id: &[u8]) -> bool {
    id.len() == REQUEST_ID_LEN && id.iter().any(|b| *b != 0)
}

/// (S5.8 slice 1) Which parameter field broke a bound of [`check_params`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParamsField {
    /// Request field 6.
    PathParams,
    /// Request field 7.
    Query,
}

impl ParamsField {
    /// The field path a `MGT_FIELD_INVALID` problem names (never the offending value).
    #[must_use]
    pub const fn path(self) -> &'static str {
        match self {
            Self::PathParams => "path_params",
            Self::Query => "query",
        }
    }
}

/// Which Param bound a request broke: the field and a fixed bound name (never the value), for the inner hops' warn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParamsBreach {
    /// The field (6 or 7).
    pub field: ParamsField,
    /// `count`, `name`, `duplicate_name`, `value_length` or `value_charset`.
    pub bound: &'static str,
}

/// (S5.8 slice 1, nv-stx3's SEAM-17 rulings of 15 and 16 November 2026) The bounds of request fields 6 and 7.
///
/// - **`path_params`:** at most [`MAX_PATH_PARAMS`] entries; names unique and matching `[a-z][a-z0-9_]{0,63}`; values
///   1..=[`MAX_PATH_PARAM_VALUE_BYTES`] bytes of visible ASCII (0x21..=0x7E: no space) with no `/`.
/// - **`query`:** at most [`MAX_PARAMS`] entries; names 1..=[`MAX_PARAM_NAME_BYTES`] bytes; values at most
///   [`MAX_PARAM_VALUE_BYTES`] bytes.
///
/// The agent renders a refusal as `MGT_FIELD_INVALID` naming [`ParamsField::path`], never the value; a handler that
/// decodes a body breaking them refuses it as [`DispatchRefusal::PathParams`] (one refusal for both fields).
///
/// # Errors
/// The first field that breaks a bound, `path_params` before `query`.
pub fn check_params(path_params: &[PathParam], query: &[PathParam]) -> Result<(), ParamsField> {
    params_breach(path_params, query).map_err(|b| b.field)
}

/// [`check_params`] naming the bound broken as well as the field (nv-stx3's SEAM-17 ruling; the inner hops' warn).
///
/// The order: `path_params` before `query`; in a field, `count` first, then each entry in turn: its `name` (the
/// grammar, or for `query` the length), then (`path_params`) `duplicate_name` of an earlier entry, `value_length`
/// and `value_charset`. A bound name is one of exactly `count`, `name`, `duplicate_name`, `value_length` and
/// `value_charset`, never a value.
///
/// # Errors
/// The first [`ParamsBreach`] in that order.
pub fn params_breach(path_params: &[PathParam], query: &[PathParam]) -> Result<(), ParamsBreach> {
    let breach = |field, bound| ParamsBreach { field, bound };
    let name_ok = |n: &str| {
        let b = n.as_bytes();
        (1..=MAX_PATH_PARAM_NAME_BYTES).contains(&b.len())
            && b.first().is_some_and(u8::is_ascii_lowercase)
            && b.iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
    };
    let path = ParamsField::PathParams;
    if path_params.len() > MAX_PATH_PARAMS {
        return Err(breach(path, "count"));
    }
    for (i, p) in path_params.iter().enumerate() {
        if !name_ok(&p.name) {
            return Err(breach(path, "name"));
        }
        if path_params.iter().take(i).any(|q| q.name == p.name) {
            return Err(breach(path, "duplicate_name"));
        }
        if !(1..=MAX_PATH_PARAM_VALUE_BYTES).contains(&p.value.len()) {
            return Err(breach(path, "value_length"));
        }
        if !p
            .value
            .bytes()
            .all(|c| (0x21..=0x7e).contains(&c) && c != b'/')
        {
            return Err(breach(path, "value_charset"));
        }
    }
    let query_field = ParamsField::Query;
    if query.len() > MAX_PARAMS {
        return Err(breach(query_field, "count"));
    }
    for p in query {
        if !(1..=MAX_PARAM_NAME_BYTES).contains(&p.name.len()) {
            return Err(breach(query_field, "name"));
        }
        if p.value.len() > MAX_PARAM_VALUE_BYTES {
            return Err(breach(query_field, "value_length"));
        }
    }
    Ok(())
}

/// Checks every field rule of a request (the schema header).
///
/// # Errors
/// The first rule broken, in field order.
pub fn check_request(r: &DispatchRequest) -> Result<(), DispatchRefusal> {
    if !id_ok(&r.request_id) {
        return Err(DispatchRefusal::RequestId);
    }
    if !is_operation_name(&r.operation) {
        return Err(DispatchRefusal::Operation);
    }
    if let Some(a) = &r.authority
        && a.to_domain().is_none()
    {
        return Err(DispatchRefusal::Authority);
    }
    if let Some(p) = &r.principal
        && (p.to_domain().is_none()
            || r.authority
                .as_ref()
                .is_some_and(|a| p.authority.as_ref() != Some(a)))
    {
        return Err(DispatchRefusal::Principal);
    }
    let scope_ok = |s: &ScopeRef| {
        matches!(
            ScopeKind::try_from(s.kind),
            Ok(ScopeKind::Tenant
                | ScopeKind::Namespace
                | ScopeKind::Bucket
                | ScopeKind::System
                | ScopeKind::Cluster)
        ) && id_ok(&s.id)
    };
    if r.target_chain.len() > MAX_TARGET_CHAIN || !r.target_chain.iter().all(scope_ok) {
        return Err(DispatchRefusal::TargetChain);
    }
    // (S2.7 task 3; SEAM-17 owners' ruling of 14 November 2026) a chain that names a bucket is exactly
    // [tenant, namespace, bucket], once each: a bucket is only ever looked up under its namespace
    let bucket_chain = [
        ScopeKind::Tenant as i32,
        ScopeKind::Namespace as i32,
        ScopeKind::Bucket as i32,
    ];
    if r.target_chain
        .iter()
        .any(|s| s.kind == ScopeKind::Bucket as i32)
        && !r.target_chain.iter().map(|s| s.kind).eq(bucket_chain)
    {
        return Err(DispatchRefusal::TargetChain);
    }
    // S4.18 B3a: each name once, so a handler reading a parameter reads the one the agent matched; S5.8 slice 1: the
    // query bounds. One rule set for both fields (check_params)
    if check_params(&r.path_params, &r.query).is_err() {
        return Err(DispatchRefusal::PathParams);
    }
    if r.idempotency
        .as_ref()
        .is_some_and(|i| i.fingerprint().is_none() || !i.actor_key_digest_ok())
    {
        return Err(DispatchRefusal::Idempotency);
    }
    if r.body.len() > MAX_REQUEST_BODY_BYTES {
        return Err(DispatchRefusal::BodyTooLarge);
    }
    if r.deadline_unix_ms == 0 {
        return Err(DispatchRefusal::Deadline);
    }
    // (S4.20 P3) field 16's bounds: at most MAX_LENT_KINDS distinct non-zero u16 kinds, each with 1..=MAX_LENT_IDS IDs of
    // 16 non-zero bytes
    // (S4.20 P4a, nv-stx6's SEAM-16 L1) sized by the bound, never by the request's own count
    let mut kinds = Vec::with_capacity(r.lent_ids.len().min(MAX_LENT_KINDS));
    for l in &r.lent_ids {
        let ok = l.kind != 0
            && u16::try_from(l.kind).is_ok()
            && !kinds.contains(&l.kind)
            && (1..=MAX_LENT_IDS).contains(&l.ids.len())
            && l.ids.iter().all(|i| id_ok(i));
        if !ok || kinds.len() >= MAX_LENT_KINDS {
            return Err(DispatchRefusal::Malformed);
        }
        kinds.push(l.kind);
    }
    Ok(())
}

/// (S4.20 P3) Most ID kinds one dispatch is lent ([`DispatchRequest::lent_ids`]).
pub const MAX_LENT_KINDS: usize = 4;
/// (S4.20 P3) Most IDs of one kind one dispatch is lent.
pub const MAX_LENT_IDS: usize = 16;

/// Decodes and checks an encoded request; an encoding over [`MAX_REQUEST_ENCODED_BYTES`] is refused before decoding.
///
/// # Errors
/// [`DispatchRefusal::Oversize`], [`DispatchRefusal::Malformed`] or the first [`check_request`] rule broken.
pub fn decode_request(encoded: &[u8]) -> Result<DispatchRequest, DispatchRefusal> {
    if encoded.len() > MAX_REQUEST_ENCODED_BYTES {
        return Err(DispatchRefusal::Oversize {
            len: encoded.len(),
            max: MAX_REQUEST_ENCODED_BYTES,
        });
    }
    let r = DispatchRequest::decode(encoded).map_err(|_| DispatchRefusal::Malformed)?;
    check_request(&r)?;
    Ok(r)
}

/// What the agent reads of an inner hop it forwards (SEAM-16 §3.19.5 "Host method `metadata.dispatch`" rule 5, as
/// ruled for KMS 2e (ii-a2)): the raw contents of fields 1, 3, 4 and 9 (empty when absent) and field 14's value. A
/// partial decode with no interpretation: the agent compares 4, 9 and 14 with its own record of the open dispatch and
/// forwards the body unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InnerHopFields<'a> {
    /// Field 1 `request_id`.
    pub request_id: &'a [u8],
    /// Field 3 `authority`'s encoded contents; an inner hop leaves it unset.
    pub authority: &'a [u8],
    /// Field 4 `principal`'s encoded contents.
    pub principal: &'a [u8],
    /// Field 9 `idempotency`'s encoded contents.
    pub idempotency: &'a [u8],
    /// Field 14 `principal_state_generation`; 0 when absent.
    pub principal_state_generation: u64,
    /// (S4.14) Field 15 `kms_admin`'s encoded contents when present (even empty): an inner hop carries none, and the
    /// agent refuses any `Some`.
    pub kms_admin: Option<&'a [u8]>,
}

/// One varint of `b` at `*at`, advancing it.
fn raw_varint(b: &[u8], at: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for shift in (0..64).step_by(7) {
        let byte = *b.get(*at)?;
        *at = at.checked_add(1)?;
        v |= u64::from(byte & 0x7F).checked_shl(shift)?;
        if byte & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

/// Reads fields 1, 3, 4, 9, 14 and (S4.14) 15 of an encoded `DispatchRequest` without decoding the rest ([`InnerHopFields`]). A
/// field the agent reads that occurs twice, a field 1, 3, 4 or 9 that is not length-delimited, a field 14 that is not a
/// varint, a group, or any truncation is [`DispatchRefusal::Malformed`]: protobuf's "last one wins" would let the
/// bytes the agent compared differ from the ones the handler decodes.
///
/// # Errors
/// [`DispatchRefusal::Oversize`] over [`MAX_REQUEST_ENCODED_BYTES`]; [`DispatchRefusal::Malformed`].
pub fn inner_hop_fields(encoded: &[u8]) -> Result<InnerHopFields<'_>, DispatchRefusal> {
    if encoded.len() > MAX_REQUEST_ENCODED_BYTES {
        return Err(DispatchRefusal::Oversize {
            len: encoded.len(),
            max: MAX_REQUEST_ENCODED_BYTES,
        });
    }
    let bad = || DispatchRefusal::Malformed;
    let mut out = InnerHopFields {
        request_id: &[],
        authority: &[],
        principal: &[],
        idempotency: &[],
        principal_state_generation: 0,
        kms_admin: None,
    };
    let mut seen = [false; 6];
    let mut at = 0usize;
    while at < encoded.len() {
        let key = raw_varint(encoded, &mut at).ok_or_else(bad)?;
        let (field, wire) = (key >> 3, key & 7);
        let slot = match field {
            1 => Some(0),
            3 => Some(1),
            4 => Some(2),
            9 => Some(3),
            14 => Some(4),
            15 => Some(5),
            _ => None,
        };
        if let Some(i) = slot {
            let first = seen.get_mut(i).ok_or_else(bad)?;
            if *first {
                return Err(bad());
            }
            *first = true;
        }
        match wire {
            0 => {
                let v = raw_varint(encoded, &mut at).ok_or_else(bad)?;
                match field {
                    14 => out.principal_state_generation = v,
                    1 | 3 | 4 | 9 | 15 => return Err(bad()),
                    _ => {}
                }
            }
            2 => {
                let len = usize::try_from(raw_varint(encoded, &mut at).ok_or_else(bad)?)
                    .map_err(|_| bad())?;
                let end = at.checked_add(len).ok_or_else(bad)?;
                let v = encoded.get(at..end).ok_or_else(bad)?;
                at = end;
                match field {
                    1 => out.request_id = v,
                    3 => out.authority = v,
                    4 => out.principal = v,
                    9 => out.idempotency = v,
                    // S4.14: an empty field 15 still counts as present, so the agent sees it
                    15 => out.kms_admin = Some(v),
                    14 => return Err(bad()),
                    _ => {}
                }
            }
            1 | 5 if slot.is_none() => {
                let n = if wire == 1 { 8 } else { 4 };
                at = at
                    .checked_add(n)
                    .filter(|e| *e <= encoded.len())
                    .ok_or_else(bad)?;
            }
            _ => return Err(bad()),
        }
    }
    Ok(out)
}

/// (S4.18 B3a; the B3a inner-hop ruling) The raw contents of every field 5 `target_chain` entry of an encoded
/// `DispatchRequest`, in wire order, without decoding them: the agent compares a nested `repository.get` request's
/// list with the open dispatch's byte for byte, so a provider can never move a read to another tenant or namespace.
/// A field 5 that is not length-delimited, more than [`MAX_TARGET_CHAIN`] entries, a group or any truncation is
/// [`DispatchRefusal::Malformed`].
///
/// # Errors
/// [`DispatchRefusal::Oversize`] over [`MAX_REQUEST_ENCODED_BYTES`]; [`DispatchRefusal::Malformed`].
pub fn target_chain_fields(encoded: &[u8]) -> Result<Vec<&[u8]>, DispatchRefusal> {
    if encoded.len() > MAX_REQUEST_ENCODED_BYTES {
        return Err(DispatchRefusal::Oversize {
            len: encoded.len(),
            max: MAX_REQUEST_ENCODED_BYTES,
        });
    }
    let bad = || DispatchRefusal::Malformed;
    let mut out = Vec::new();
    let mut at = 0usize;
    while at < encoded.len() {
        let key = raw_varint(encoded, &mut at).ok_or_else(bad)?;
        let (field, wire) = (key >> 3, key & 7);
        match wire {
            0 if field != 5 => {
                raw_varint(encoded, &mut at).ok_or_else(bad)?;
            }
            2 => {
                let len = usize::try_from(raw_varint(encoded, &mut at).ok_or_else(bad)?)
                    .map_err(|_| bad())?;
                let end = at.checked_add(len).ok_or_else(bad)?;
                let v = encoded.get(at..end).ok_or_else(bad)?;
                at = end;
                if field == 5 {
                    if out.len() == MAX_TARGET_CHAIN {
                        return Err(bad());
                    }
                    out.push(v);
                }
            }
            1 | 5 if field != 5 => {
                let n = if wire == 1 { 8 } else { 4 };
                at = at
                    .checked_add(n)
                    .filter(|e| *e <= encoded.len())
                    .ok_or_else(bad)?;
            }
            _ => return Err(bad()),
        }
    }
    Ok(out)
}

/// The answer refusing one dispatch with `code`: its SEAM-20 §3.21 problem document (`application/problem+json`), status
/// from the registry (the code's approved override, else its kind's), for request `request_id`, with no revision.
/// `None` for an unregistered code, or one whose effect needs a reconcile reference (INV-ERR-13): a refusal here never
/// claims an effect it cannot name.
#[must_use]
pub fn problem_response(
    code: nv_stx_errors::ErrorCode,
    request_id: &[u8; REQUEST_ID_LEN],
) -> Option<DispatchResponse> {
    problem_response_reconciled(code, request_id, None)
}

/// [`problem_response`] with the `reconcile` reference the handler chose: required for a code whose effect is
/// `unknown` (INV-ERR-13; for example `MD_AMBIGUOUS_COMMIT` with its `Commit` identity). A `Commit` reference is
/// operator-only: the route that answers a tenant caller removes it (`Problem::for_tenant_caller`).
#[must_use]
pub fn problem_response_reconciled(
    code: nv_stx_errors::ErrorCode,
    request_id: &[u8; REQUEST_ID_LEN],
    reconcile: Option<nv_stx_errors::map::problem::ProblemReconcile>,
) -> Option<DispatchResponse> {
    problem_document(code, request_id, reconcile, None, None)
}

/// S6.23 M9-2b: [`problem_response`] whose `detail` is `detail` instead of the code's registered message (a handler's
/// specific reason, for example R28 (e)'s "the last Active member"; never a secret or another scope's name). `None`
/// as [`problem_response`], and for a detail the document refuses (over 512 characters).
#[must_use]
pub fn problem_response_detailed(
    code: nv_stx_errors::ErrorCode,
    request_id: &[u8; REQUEST_ID_LEN],
    detail: &str,
) -> Option<DispatchResponse> {
    problem_document(code, request_id, None, Some(detail), None)
}

/// (S4.10b2-2) [`problem_response`] with the registered `params` the handler names (for example a `MGT_FIELD_INVALID`
/// refusal's `field`: the offending body field's name, never its value). `None` as [`problem_response`].
#[must_use]
pub fn problem_response_with_params(
    code: nv_stx_errors::ErrorCode,
    request_id: &[u8; REQUEST_ID_LEN],
    params: std::collections::BTreeMap<String, nv_stx_errors::map::problem::ParamValue>,
) -> Option<DispatchResponse> {
    problem_document(code, request_id, None, None, Some(params))
}

fn problem_document(
    code: nv_stx_errors::ErrorCode,
    request_id: &[u8; REQUEST_ID_LEN],
    reconcile: Option<nv_stx_errors::map::problem::ProblemReconcile>,
    detail: Option<&str>,
    params: Option<std::collections::BTreeMap<String, nv_stx_errors::map::problem::ParamValue>>,
) -> Option<DispatchResponse> {
    use nv_stx_errors::map::problem::{CONCEALED_CODES, Problem, ProblemRetry, http_status_for};
    let entry = nv_stx_errors::registry::lookup(code)?;
    let rid = nv_stx_types::id::RequestId::from_bytes(*request_id).ok()?;
    let kind = entry.kind().public_code();
    let status = http_status_for(entry);
    let p = Problem {
        type_uri: format!("urn:nv-stx:problem:{kind}"),
        title: entry.kind().title().to_owned(),
        status,
        code: kind.to_owned(),
        // SEAM-20 INV-ERR-06: a concealed rejection never names itself
        detail_code: (!CONCEALED_CODES.contains(&entry.name())).then(|| entry.name().to_owned()),
        detail: detail.unwrap_or(entry.message()).to_owned(),
        request_id: rid.to_text(),
        retry: ProblemRetry {
            class: entry.retry(),
            after_ms: None,
        },
        effect: entry.effect(),
        reconcile,
        operation_id: None,
        field_errors: Vec::new(),
        params,
        guard: None,
        origin: None,
        vendor: None,
    };
    p.check().ok()?;
    Some(DispatchResponse {
        status: u32::from(status),
        body: serde_json::to_vec(&p).ok()?,
        etag_revision: None,
        audit_ref: Vec::new(),
    })
}

/// Decodes and checks an encoded response; an encoding over [`MAX_RESPONSE_ENCODED_BYTES`] is refused before decoding.
/// The 2xx-needs-`audit_ref` rule (INV-MGT-12) binds a route's final response, checked where the route answers; it is
/// not applied here, so an inner hop's answer (CP-019 to the agent forwarding for CP-023) may omit `audit_ref`.
///
/// # Errors
/// [`DispatchRefusal::Oversize`], [`DispatchRefusal::Malformed`] or [`DispatchRefusal::Status`].
pub fn decode_response(encoded: &[u8]) -> Result<DispatchResponse, DispatchRefusal> {
    if encoded.len() > MAX_RESPONSE_ENCODED_BYTES {
        return Err(DispatchRefusal::Oversize {
            len: encoded.len(),
            max: MAX_RESPONSE_ENCODED_BYTES,
        });
    }
    let r = DispatchResponse::decode(encoded).map_err(|_| DispatchRefusal::Malformed)?;
    if !(100..=599).contains(&r.status) {
        return Err(DispatchRefusal::Status);
    }
    if r.audit_ref.len() > MAX_AUDIT_REF_BYTES {
        return Err(DispatchRefusal::AuditRef);
    }
    Ok(r)
}

/// Why a route's committed answer cannot be returned as a success (INV-MGT-12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditRefusal {
    /// No `audit_ref`.
    Missing,
    /// The bytes are not a SEAM-18 `AuditRef`, or one without its stream, a 16-byte event ID or a position.
    Malformed,
    /// Not the route's tier: a T1 (in-transaction outbox) reference at an outbox position for a namespace route; (S4.2-B)
    /// a T2 reference at a head position, partition 0, for a tenant administrative route.
    Tier,
    /// The reference's stream is not the route's namespace (or, for a tenant route, its tenant).
    Scope,
}

/// The INV-MGT-12 check of a namespace route's committed 2xx (SEAM-17 §3.2.1 host checks; nv-stx's and nv-stx3's
/// rulings of 13 November 2026 for `PATCH /v1/namespaces/{namespace_id}/security-profile`): the answer carries a SEAM-18
/// `AuditRef` of tier T1, at an outbox position, whose stream scope is `Namespace` with exactly `tenant` and
/// `namespace`. The audit is written by CP-019 in the mutation's own transaction, so a route that commits without one,
/// or with another tier's or another namespace's, answers `ERR_OUTCOME_UNKNOWN` (it committed, unaudited as far as the
/// caller can tell), never the 2xx. A non-2xx answer is not checked.
///
/// # Errors
/// The first rule broken.
pub fn check_route_audit(
    r: &DispatchResponse,
    tenant: &[u8; 16],
    namespace: &[u8; 16],
) -> Result<(), AuditRefusal> {
    use nv_stx_telemetry::audit::proto::{
        AuditRef, ScopeKind as TelScope, StreamKind, audit_ref::Position,
    };
    if !(200..300).contains(&r.status) {
        return Ok(());
    }
    if r.audit_ref.is_empty() {
        return Err(AuditRefusal::Missing);
    }
    if r.audit_ref.len() > MAX_AUDIT_REF_BYTES {
        return Err(AuditRefusal::Malformed);
    }
    let a = AuditRef::decode(r.audit_ref.as_slice()).map_err(|_| AuditRefusal::Malformed)?;
    let (Some(stream), true, Some(position)) = (&a.stream, id_ok(&a.event_id), &a.position) else {
        return Err(AuditRefusal::Malformed);
    };
    if stream.stream_kind != StreamKind::T1 as i32 || !matches!(position, Position::Outbox(_)) {
        return Err(AuditRefusal::Tier);
    }
    let Some(scope) = &stream.scope else {
        return Err(AuditRefusal::Malformed);
    };
    if scope.kind != TelScope::Namespace as i32
        || scope.tenant_id.as_slice() != tenant
        || scope.namespace_id.as_slice() != namespace
    {
        return Err(AuditRefusal::Scope);
    }
    Ok(())
}

/// (S4.2-B, WP-D3-02 task 5) The INV-MGT-12 check of a TENANT administrative route's committed 2xx (`PATCH
/// /v1/tenants/{tenant_id}/limits`; S2.7 task 3 slice 1's tenant installation create, nv-stx3's T2 ruling of 14
/// November 2026): the answer carries a SEAM-18 `AuditRef` of tier T2 at a head position (seq ≥ 1),
/// partition 0, whose stream scope is `Tenant` with exactly `tenant` (no namespace). CP-019 appends that event in the
/// mutation's own transaction, so a 2xx without one, or with another tier's, position's or scope's, is the caller's
/// `ERR_OUTCOME_UNKNOWN`, never the 2xx. A non-2xx answer is not checked.
///
/// # Errors
/// The first rule broken.
pub fn check_tenant_route_audit(
    r: &DispatchResponse,
    tenant: &[u8; 16],
) -> Result<(), AuditRefusal> {
    use nv_stx_telemetry::audit::proto::{
        AuditRef, ScopeKind as TelScope, StreamKind, audit_ref::Position,
    };
    if !(200..300).contains(&r.status) {
        return Ok(());
    }
    if r.audit_ref.is_empty() {
        return Err(AuditRefusal::Missing);
    }
    if r.audit_ref.len() > MAX_AUDIT_REF_BYTES {
        return Err(AuditRefusal::Malformed);
    }
    let a = AuditRef::decode(r.audit_ref.as_slice()).map_err(|_| AuditRefusal::Malformed)?;
    let (Some(stream), true, Some(position)) = (&a.stream, id_ok(&a.event_id), &a.position) else {
        return Err(AuditRefusal::Malformed);
    };
    let head = matches!(position, Position::Head(h) if h.seq >= 1);
    if stream.stream_kind != StreamKind::T2 as i32 || !head || stream.partition != [0, 0] {
        return Err(AuditRefusal::Tier);
    }
    let Some(scope) = &stream.scope else {
        return Err(AuditRefusal::Malformed);
    };
    if scope.kind != TelScope::Tenant as i32
        || scope.tenant_id.as_slice() != tenant
        || !scope.namespace_id.is_empty()
    {
        return Err(AuditRefusal::Scope);
    }
    Ok(())
}

/// (S6.23 M9-2; nv-stx3's R20, 16 November 2026) The INV-MGT-12 check of a system-scope cluster route's committed 2xx
/// (`S/membership`): the answer carries a SEAM-18 `AuditRef` of tier T2 at a head position (seq at least 1) whose
/// stream is the infrastructure stream: system scope, partition 0. CP-019 appends that record in the change's own
/// transaction, so any other answer is `ERR_OUTCOME_UNKNOWN`, never the 2xx. A non-2xx answer is not checked.
///
/// # Errors
/// The first rule broken.
pub fn check_system_audit(r: &DispatchResponse) -> Result<(), AuditRefusal> {
    use nv_stx_telemetry::audit::proto::{
        AuditRef, ScopeKind as TelScope, StreamKind, audit_ref::Position,
    };
    if !(200..300).contains(&r.status) {
        return Ok(());
    }
    if r.audit_ref.is_empty() {
        return Err(AuditRefusal::Missing);
    }
    if r.audit_ref.len() > MAX_AUDIT_REF_BYTES {
        return Err(AuditRefusal::Malformed);
    }
    let a = AuditRef::decode(r.audit_ref.as_slice()).map_err(|_| AuditRefusal::Malformed)?;
    let (Some(stream), true, Some(position)) = (&a.stream, id_ok(&a.event_id), &a.position) else {
        return Err(AuditRefusal::Malformed);
    };
    if stream.stream_kind != StreamKind::T2 as i32
        || !matches!(position, Position::Head(h) if h.seq >= 1)
    {
        return Err(AuditRefusal::Tier);
    }
    let Some(scope) = &stream.scope else {
        return Err(AuditRefusal::Malformed);
    };
    if scope.kind != TelScope::System as i32
        || !scope.tenant_id.is_empty()
        || !scope.namespace_id.is_empty()
        || stream.partition.as_slice() != [0, 0]
    {
        return Err(AuditRefusal::Scope);
    }
    Ok(())
}
