//! The `nvcc/1` request and response envelopes (SEAM-23 §3.11.1 `channel-request`, §3.11.2 `channel-response`) and
//! the credential-renewal bodies a card-originated `con.credential.renew` request carries (§3.6.1).
//!
//! Every body follows the §3.9.3 rules in [`crate::cbor`]: deterministic CBOR, integer keys, key `0` the
//! critical-keys array, unlisted unknown keys ignored, nested maps under owner ruling R-C1. The 64 KiB structured-body
//! cap of R-C2 ([`crate::cbor::MAX_BODY_CBOR`]) applies to the whole envelope, inline body included.
//!
//! Scope (SEAM-23 owner ruling RN-1, 7 November 2026): request keys 1-12, 14 and 16, response keys 1-6. The inline
//! body form only (`{1: bstr ≤ 65 536}`); the streamed form (`{2, 3}`) and request keys 13 `on_behalf_of` and 15
//! `trace` are refused when present (and when key 0 lists them), fail closed, until the slice that uses them.
//!
//! Request key 14 `dev` ([`DevBinding`], WP-D1-01 T6a; nv-stx3's ruling as SEAM-23/SEAM-17 owner, 8 November 2026):
//! `{1: node_id id128, 2: binding_generation uint ≥ 1, 3: principal id128 (PrincipalId), 4: dev_session_id id128,
//! 5: development_epoch uint ≥ 1, ? 6: grant_id id128, 7: ttl_ms 1000-900000}`. Key 6 was a `DebugGrantId`; that kind
//! (SEAM-02 0x001E `db`) is retired by operator ruling q78 with no Rust type, so key 6 is carried as an untyped
//! [`Id128`] (non-zero), never minted or interpreted by this crate. It is present exactly
//! when key 8 is a named `dev.*` operation. Unlike every other nested map here, an unknown key in it is refused, never
//! ignored: it carries authority, so a new key comes with a new feature bit.
//!
//! Choices of this crate the seam text owes a row for:
//! - Request key 8 `op.method` codes: 1 GET, 2 HEAD, 3 POST, 4 PUT, 5 PATCH, 6 DELETE ([`HttpMethod`]).
//! - `BodyDescriptor::Empty` is `{1: h''}`: key 16 (request) and key 6 (response) carry no `?` in the tables, so they
//!   are required, and an empty inline body is the one encoding of "no body".
//! - Request key 11 and response key 4 (`headers`) are required too; no headers is `[]`. A name appears at most once,
//!   and a value is header-safe text (visible ASCII, space and tab; no CR or LF).
//! - The path is visible ASCII with no `?`, `#` or `.`/`..` segment; a query is non-empty visible ASCII with no `#`;
//!   a name is 1-64 bytes of `[a-z0-9._-]`; `expected_revision` is non-empty header-safe text.
//! - `operation_key` follows SEAM-20 §3.16's `Idempotency-Key` format: 16-128 bytes of `[A-Za-z0-9._~-]`.
//! - Response key 3 `error` carries SEAM-20 `ErrorStatus` (`nv_stx_errors::map::rpc::ErrorStatus`) as a CBOR map
//!   keyed by its proto field numbers, fields 1-7 only: `{1: code ≠ 0, 2: kind, 3: retry, 4: effect, ? 5: guard tstr
//!   1-64, ? 6: retry_after_ms ≥ 1, ? 7: {1: reconcile kind 1-9, 2: id bstr 8 | 16, ? 3: part ≥ 1, ? 4: digest bstr
//!   32, ? 5: attempt ≥ 1}}` (u32 each). An absent optional is omitted, never zero or empty, so one status has one
//!   encoding. Fields 8-12 (params, partial, origin, message ID, vendor) never cross the channel: the encoder refuses
//!   a status carrying them and the decoder ignores those keys (R-C1). A status rides only with `http_status` ≥ 400.
//! - `pop_sig` is 1-72 bytes (the longest DER ECDSA P-256 signature); the chain holds at least one non-empty bstr.

use std::num::NonZeroU64;

use nv_stx_dcbor::DValue;
use nv_stx_errors::map::rpc::{ErrorStatus, WireReconcile};
use nv_stx_types::id::{
    CaptureId, DevSessionId, InstallationId, NodeId, OperationId, PrincipalId, RequestId,
};
use nv_stx_types::{ArtifactDigest, Id128};

use crate::action_groups::ActionGroup;
use crate::cbor::{
    BodyError, Res, array, body, bytes, decode_value, encode_body, field, fixed, id16, need,
    nested_map, text, u, uint,
};
use crate::hello::{MAX_IDEMPOTENCY_KEY, MIN_IDEMPOTENCY_KEY};

/// `channel-request`'s highest key.
const REQUEST_LAST: u64 = 16;
/// `channel-response`'s highest key.
const RESPONSE_LAST: u64 = 6;
/// The renew request body's highest key.
const RENEW_REQUEST_LAST: u64 = 5;
/// The renew response body's highest key.
const RENEW_RESPONSE_LAST: u64 = 3;
/// The `con.delegation.update` request and answer bodies' highest key (nv-stx3's ruling R-C3-5).
const DELEGATION_LAST: u64 = 2;
/// The `dev.capabilities.get` answer's highest key.
const DEV_CAPABILITIES_LAST: u64 = 3;
/// The `dev.state.snapshot` answer's highest key.
const DEV_STATE_LAST: u64 = 8;
/// The `dev.processes.list` answer's highest key.
const DEV_PROCESSES_LAST: u64 = 1;
/// The `dev.faults.arm` request body's highest key (8: the storage selector, S2.13 PR-3).
const DEV_FAULT_ARM_LAST: u64 = 8;
/// The `dev.faults.arm` answer's highest key.
const DEV_FAULT_ARMED_LAST: u64 = 3;
/// The `dev.faults.disarm` request body's highest key.
const DEV_FAULT_DISARM_LAST: u64 = 1;
/// The `dev.faults.disarm` answer's highest key.
const DEV_FAULT_DISARMED_LAST: u64 = 2;
/// The `dev.workspace.reset|reseed` request body's highest key.
const DEV_WORKSPACE_RESET_LAST: u64 = 1;
/// The `dev.workspace.reset|reseed` answer's highest key.
const DEV_WORKSPACE_RESULT_LAST: u64 = 3;
/// The `dev.dumps.capture` request body's highest key.
const DEV_DUMP_CAPTURE_LAST: u64 = 1;
/// The `dev.dumps.capture` answer's highest key.
const DEV_DUMP_CAPTURED_LAST: u64 = 4;
/// The `dev.dumps.list` answer's highest key.
const DEV_DUMPS_LAST: u64 = 2;
/// The `dev.dumps.fetch` request body's highest key.
const DEV_DUMP_FETCH_LAST: u64 = 3;
/// The `dev.dumps.fetch` answer's highest key.
const DEV_DUMP_CHUNK_LAST: u64 = 4;
/// The `dev.profiles.start` request body's highest key.
const DEV_PROFILE_START_LAST: u64 = 3;
/// The `dev.profiles.start` answer's highest key.
const DEV_PROFILE_STARTED_LAST: u64 = 5;
/// The `dev.bundles.capture` answer's highest key.
const DEV_BUNDLE_CONTRIBUTION_LAST: u64 = 6;
/// The `dev.test_clock.set` request body's and the `dev.test_clock.set|get` answers' highest key.
const DEV_TEST_CLOCK_LAST: u64 = 3;
/// The most entries in each list of a `dev.capabilities.get` answer.
pub const MAX_DEV_CAPABILITIES: usize = 64;

/// Request keys §3.11.1 lists that this slice does not build (RN-1): 13 `on_behalf_of`, 15 `trace`.
pub const UNBUILT_REQUEST_KEYS: [u64; 2] = [13, 15];
/// [`DevBinding`]'s highest key.
const DEV_BINDING_LAST: u64 = 7;
/// The named operations that carry a [`DevBinding`] (key 14) start with this.
pub const DEV_OP_PREFIX: &str = "dev.";
/// The longest route path, in bytes (key 8).
pub const MAX_PATH: usize = 2048;
/// The longest query, in bytes (key 8).
pub const MAX_QUERY: usize = 2048;
/// The longest named operation, in bytes (key 8).
pub const MAX_OP_NAME: usize = 64;
/// Node routes the HTTP form may name start with this (key 8, `/v1/…` only).
pub const ROUTE_PREFIX: &str = "/v1/";
/// The most headers an envelope carries (request key 11, response key 4).
pub const MAX_HEADERS: usize = 8;
/// The shortest `ttl_ms` (key 12).
pub const MIN_TTL_MS: u64 = 1_000;
/// The longest `ttl_ms` (key 12).
pub const MAX_TTL_MS: u64 = 900_000;
/// The largest inline body, in bytes (key 16 `{1: bstr ≤ 65 536}`); the whole envelope is capped at 64 KiB as well.
pub const MAX_INLINE_BODY: usize = 65_536;
/// The longest `pop_sig` (DER ECDSA P-256), in bytes.
pub const MAX_POP_SIG: usize = 72;
/// The longest `ErrorStatus` guard (SEAM-20 `MAX_GUARD`).
pub const MAX_GUARD: usize = nv_stx_errors::map::rpc::MAX_GUARD;

/// The card-originated credential renewal (§3.6.1, §3.13).
pub const RENEW_OP: &str = "con.credential.renew";

/// §3.13's console-originated named operations (WP-D1-01 C3).
pub const DELEGATION_UPDATE_OP: &str = "con.delegation.update";
/// §3.13: verify and journal a signed desired-state receipt (§3.15.3).
pub const DESIRED_STATE_PUT_OP: &str = "con.desired_state.put";
/// §3.13: verify and store an owner-issued transfer authorization (§3.7.2).
pub const TRANSFER_OFFER_OP: &str = "con.transfer.offer";
/// How long the console waits for the card's answer to `con.delegation.update` (`ttl_ms`, key 12).
pub const DELEGATION_TTL_MS: u64 = 30_000;

/// SEAM-17 §3.18.4 (WP-D1-01 T6c): which debug, trace and fault capabilities this card build has. A read; no grant.
pub const DEV_CAPABILITIES_GET_OP: &str = "dev.capabilities.get";
/// SEAM-17 §3.18.4 (WP-D1-01 T6d): a bounded card state snapshot (generations, digests, journal summary). A read; no
/// grant.
pub const DEV_STATE_SNAPSHOT_OP: &str = "dev.state.snapshot";
/// SEAM-17 §3.18.4 (S2.11 WP-D1-11): the card's hosted provider processes, providers only in this build (plugin
/// workers are not listed). A read; no grant. Its 200 body is [`DevProcesses`].
pub const DEV_PROCESSES_LIST_OP: &str = "dev.processes.list";
/// SEAM-17 §3.18.4 (WP-D1-11): arm one named failpoint (§3.18.6) on this card. A mutation (it carries an
/// `operation_key`); its body is [`DevFaultArm`], its 200 body [`DevFaultArmed`].
pub const DEV_FAULTS_ARM_OP: &str = "dev.faults.arm";
/// SEAM-17 §3.18.4 (S2.13 WP-D1-13): disarm the failpoint the development session (key 14.4) armed under one `seq`. A
/// mutation; its body is [`DevFaultDisarm`], its 200 body [`DevFaultDisarmed`].
pub const DEV_FAULTS_DISARM_OP: &str = "dev.faults.disarm";
/// SEAM-17 §3.18.4 (WP-D1-04 task 5): replace the development session's disposable workspace on this card, keeping
/// its identity, binding and revocation floors. A mutation; its body is [`DevWorkspaceReset`], its 200 body
/// [`DevWorkspaceResult`].
pub const DEV_WORKSPACE_RESET_OP: &str = "dev.workspace.reset";
/// As [`DEV_WORKSPACE_RESET_OP`], and the workspace's synthetic fixtures are reseeded.
pub const DEV_WORKSPACE_RESEED_OP: &str = "dev.workspace.reseed";
/// SEAM-17 §3.18.4 (S2.11 slice 2, WP-D1-11): a controlled core dump of one hosted provider process of an
/// installation the binding created, written on the card by the helper's dump writer while the process keeps running.
/// A mutation; its body is [`DevDumpCapture`], its 200 body [`DevDumpCaptured`].
pub const DEV_DUMPS_CAPTURE_OP: &str = "dev.dumps.capture";
/// SEAM-17 §3.18.4 (S2.11 slice 2, WP-D1-11): the card's controlled dumps, from their capture labels. A read; its 200
/// body is [`DevDumps`].
pub const DEV_DUMPS_LIST_OP: &str = "dev.dumps.list";
/// SEAM-17 §3.18.4 (S2.11 slice 2b, WP-D1-11): one chunk of a controlled dump's core file, for the binding that
/// SEAM-17 §3.18.4 (S2.11 slice 3, WP-D1-11; XO, 18 November 2026): a bounded CPU profile (`perf record`, at most
/// [`MAX_DEV_PROFILE_SECONDS`]) of one hosted provider process of an installation the binding created, written on the
/// card by the helper's profile writer; synchronous (`dev.profiles.stop` is not built). A mutation; its body is
/// [`DevProfileStart`], its 200 body [`DevProfileStarted`]. The profile is listed and fetched as a dump is.
pub const DEV_PROFILES_START_OP: &str = "dev.profiles.start";
/// created the dumped installation. A read; its body is [`DevDumpFetch`], its 200 body [`DevDumpChunk`].
pub const DEV_DUMPS_FETCH_OP: &str = "dev.dumps.fetch";
/// SEAM-17 §3.18.4 (S2.13 PR-4, WP-D1-13): this card's typed contribution to a development session's repro bundle
/// (loaded core, platform facts, installed set, the session's armed faults). A read (XO ruling OQ2: no
/// `operation_key`, no card audit); no body; its 200 body is [`DevBundleContribution`].
pub const DEV_BUNDLES_CAPTURE_OP: &str = "dev.bundles.capture";
/// Test-clock slice (c) of SEAM-06: set the development test clock's script (offset, uncertainty, steps) on this card,
/// held by its storage for the current development epoch only. A mutation; its body and its 200 body are
/// [`DevTestClock`]. The card checks the script's bounds (`nv_stx_locks::time::test_clock::Script`) before storage is
/// asked; this codec checks only the shape.
pub const DEV_TEST_CLOCK_SET_OP: &str = "dev.test_clock.set";
/// Test-clock slice (c) of SEAM-06: the development test clock's script the card holds now. A read; no body; its 200
/// body is [`DevTestClock`]. No script is the card's `ERR_CONCEALED_NOT_FOUND`.
pub const DEV_TEST_CLOCK_GET_OP: &str = "dev.test_clock.get";

/// The fixed action group of a §3.13 console-originated named operation, or of a `dev.*` operation a card serves
/// (group `dev`, nv-stx3's T6c ruling); `None` for any other name.
pub fn console_op_group(name: &str) -> Option<ActionGroup> {
    match name {
        DELEGATION_UPDATE_OP | DESIRED_STATE_PUT_OP => Some(ActionGroup::Observe),
        TRANSFER_OFFER_OP => Some(ActionGroup::Transfer),
        DEV_CAPABILITIES_GET_OP
        | DEV_STATE_SNAPSHOT_OP
        | DEV_PROCESSES_LIST_OP
        | DEV_FAULTS_ARM_OP
        | DEV_FAULTS_DISARM_OP
        | DEV_WORKSPACE_RESET_OP
        | DEV_WORKSPACE_RESEED_OP
        | DEV_DUMPS_CAPTURE_OP
        | DEV_DUMPS_LIST_OP
        | DEV_BUNDLES_CAPTURE_OP
        | DEV_DUMPS_FETCH_OP
        | DEV_PROFILES_START_OP
        | DEV_TEST_CLOCK_SET_OP
        | DEV_TEST_CLOCK_GET_OP => Some(ActionGroup::Dev),
        _ => None,
    }
}
/// RN-2: the `ttl_ms` of a renew request.
pub const RENEW_TTL_MS: u64 = 30_000;
/// RN-2: the renew `operation_key` is this prefix and 32 lowercase hex digits (`nv_stx_identity::cert::
/// renew_operation_key` computes it; this codec crate holds no crypto, SEAM-01 §3.14).
pub const RENEW_OPERATION_KEY_PREFIX: &str = "con-renew-";
/// RN-2: the hex digits after [`RENEW_OPERATION_KEY_PREFIX`].
pub const RENEW_OPERATION_KEY_HEX: usize = 32;

/// Whether `k` has the RN-2 renew `operation_key` shape: [`RENEW_OPERATION_KEY_PREFIX`] and
/// [`RENEW_OPERATION_KEY_HEX`] lowercase hex digits.
pub fn is_renew_operation_key(k: &str) -> bool {
    k.strip_prefix(RENEW_OPERATION_KEY_PREFIX).is_some_and(|h| {
        h.len() == RENEW_OPERATION_KEY_HEX
            && h.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    })
}

/// Request key 8 `op.method` (this crate's code table; the seam owes the row).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HttpMethod {
    /// 1
    Get,
    /// 2
    Head,
    /// 3
    Post,
    /// 4
    Put,
    /// 5
    Patch,
    /// 6
    Delete,
}

impl HttpMethod {
    /// Every method, in code order.
    pub const ALL: [HttpMethod; 6] = [
        HttpMethod::Get,
        HttpMethod::Head,
        HttpMethod::Post,
        HttpMethod::Put,
        HttpMethod::Patch,
        HttpMethod::Delete,
    ];

    /// The wire code.
    pub const fn code(self) -> u64 {
        match self {
            HttpMethod::Get => 1,
            HttpMethod::Head => 2,
            HttpMethod::Post => 3,
            HttpMethod::Put => 4,
            HttpMethod::Patch => 5,
            HttpMethod::Delete => 6,
        }
    }

    /// The method of a wire code, or `None`.
    pub fn from_code(c: u64) -> Option<Self> {
        Self::ALL.iter().copied().find(|m| m.code() == c)
    }

    /// The HTTP token.
    pub const fn name(self) -> &'static str {
        match self {
            HttpMethod::Get => "GET",
            HttpMethod::Head => "HEAD",
            HttpMethod::Post => "POST",
            HttpMethod::Put => "PUT",
            HttpMethod::Patch => "PATCH",
            HttpMethod::Delete => "DELETE",
        }
    }
}

/// Request key 8: a node route (`/v1/…`) or a named `dev.*` / `con.*` operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChannelOp {
    /// `{1: method, 2: path, ? 3: query}`.
    Http {
        /// The method.
        method: HttpMethod,
        /// Starts with [`ROUTE_PREFIX`]; at most [`MAX_PATH`] bytes.
        path: String,
        /// At most [`MAX_QUERY`] bytes, never empty.
        query: Option<String>,
    },
    /// `{4: name}`, at most [`MAX_OP_NAME`] bytes.
    Named(String),
}

/// A header name on one direction's allowlist.
pub trait AllowedHeader: Copy + Eq + Sized + 'static {
    /// The allowlist, in table order.
    const ALL: &'static [Self];
    /// The lowercase wire name.
    fn name(self) -> &'static str;
}

/// Request key 11's allowlist.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RequestHeader {
    /// `content-type`
    ContentType,
    /// `accept`
    Accept,
    /// `if-none-match`
    IfNoneMatch,
    /// `nv-stx-chunk-sha256`
    ChunkSha256,
}

impl AllowedHeader for RequestHeader {
    const ALL: &'static [Self] = &[
        RequestHeader::ContentType,
        RequestHeader::Accept,
        RequestHeader::IfNoneMatch,
        RequestHeader::ChunkSha256,
    ];
    fn name(self) -> &'static str {
        match self {
            RequestHeader::ContentType => "content-type",
            RequestHeader::Accept => "accept",
            RequestHeader::IfNoneMatch => "if-none-match",
            RequestHeader::ChunkSha256 => "nv-stx-chunk-sha256",
        }
    }
}

/// Response key 4's allowlist.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ResponseHeader {
    /// `etag`
    Etag,
    /// `location`
    Location,
    /// `idempotent-replayed`
    IdempotentReplayed,
    /// `retry-after`
    RetryAfter,
    /// `content-type`
    ContentType,
}

impl AllowedHeader for ResponseHeader {
    const ALL: &'static [Self] = &[
        ResponseHeader::Etag,
        ResponseHeader::Location,
        ResponseHeader::IdempotentReplayed,
        ResponseHeader::RetryAfter,
        ResponseHeader::ContentType,
    ];
    fn name(self) -> &'static str {
        match self {
            ResponseHeader::Etag => "etag",
            ResponseHeader::Location => "location",
            ResponseHeader::IdempotentReplayed => "idempotent-replayed",
            ResponseHeader::RetryAfter => "retry-after",
            ResponseHeader::ContentType => "content-type",
        }
    }
}

/// Request key 16 / response key 6.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BodyDescriptor {
    /// No body: `{1: h''}`.
    Empty,
    /// 1..=[`MAX_INLINE_BODY`] bytes carried unchanged (the node route's JSON, or a `con.*` CBOR body).
    Inline(Vec<u8>),
}

impl BodyDescriptor {
    /// The body bytes (empty for [`BodyDescriptor::Empty`]).
    pub fn bytes(&self) -> &[u8] {
        match self {
            BodyDescriptor::Empty => &[],
            BodyDescriptor::Inline(b) => b,
        }
    }
}

/// The `channel-request` envelope (§3.11.1 keys 1-12 and 16).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelRequest {
    /// Key 1.
    pub request_id: RequestId,
    /// Key 2: per session and side, from 1.
    pub seq: NonZeroU64,
    /// Key 3: the card the request is for (for a card-originated request, the sending card, RN-2).
    pub target: NodeId,
    /// Key 4.
    pub binding_generation: NonZeroU64,
    /// Key 5.
    pub credential_generation: NonZeroU64,
    /// Key 6.
    pub delegation_revision: u64,
    /// Key 7.
    pub action_group: ActionGroup,
    /// Key 8.
    pub op: ChannelOp,
    /// Key 9: SEAM-20 §3.16 format.
    pub operation_key: Option<String>,
    /// Key 10: becomes `If-Match`.
    pub expected_revision: Option<String>,
    /// Key 11: at most [`MAX_HEADERS`], each name once.
    pub headers: Vec<(RequestHeader, String)>,
    /// Key 12: [`MIN_TTL_MS`]..=[`MAX_TTL_MS`].
    pub ttl_ms: u64,
    /// Key 14: exactly when `op` is a named `dev.*` operation.
    pub dev: Option<DevBinding>,
    /// Key 16.
    pub body: BodyDescriptor,
    /// Key 0: strictly ascending, known built keys only; empty = absent.
    pub critical_keys: Vec<u64>,
}

/// Request key 14 `dev` (SEAM-17 §3.18.4 `DevBinding`; keys by nv-stx3's ruling, 8 November 2026). The card checks it
/// in §3.12 check 8 (a later slice): `node_id` is the target, `binding_generation` is key 4, the card is in
/// development mode at `development_epoch`, and the deadline is the earlier of key 12 and `ttl_ms`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevBinding {
    /// Key 1.
    pub node_id: NodeId,
    /// Key 2.
    pub binding_generation: NonZeroU64,
    /// Key 3.
    pub principal: PrincipalId,
    /// Key 4.
    pub dev_session_id: DevSessionId,
    /// Key 5.
    pub development_epoch: NonZeroU64,
    /// Key 6: required by process-affecting operations only. Untyped: its kind, `DebugGrantId`, is retired (q78).
    pub grant_id: Option<Id128>,
    /// Key 7: [`MIN_TTL_MS`]..=[`MAX_TTL_MS`], relative to receipt.
    pub ttl_ms: u64,
}

impl DevBinding {
    fn value(&self) -> DValue {
        let mut m = vec![
            (u(1), bytes(self.node_id.as_bytes())),
            (u(2), u(self.binding_generation.get())),
            (u(3), bytes(self.principal.as_bytes())),
            (u(4), bytes(self.dev_session_id.as_bytes())),
            (u(5), u(self.development_epoch.get())),
        ];
        if let Some(g) = &self.grant_id {
            m.push((u(6), bytes(g.as_bytes())));
        }
        m.push((u(7), u(self.ttl_ms)));
        DValue::Map(m)
    }

    fn decode(v: &DValue) -> Res<DevBinding> {
        let e = nested_map(v, "key 14 dev is not a map")?;
        // nv-stx3's ruling: an unknown key in a DevBinding is refused, never ignored (it carries authority)
        if e.iter()
            .any(|(k, _)| !matches!(k, DValue::Uint(n) if (1..=DEV_BINDING_LAST).contains(n)))
        {
            return Err(BodyError::UnknownKey);
        }
        const NODE: &str = "key 14.1 node_id is not a 16-byte ID";
        const PRIN: &str = "key 14.3 principal is not a 16-byte ID";
        const SESS: &str = "key 14.4 dev_session_id is not a 16-byte ID";
        const GRANT: &str = "key 14.6 grant_id is not a 16-byte ID";
        let ttl_ms = uint(
            need(e, 7, "key 14.7 ttl_ms is missing")?,
            "key 14.7 is not a uint",
        )?;
        if !(MIN_TTL_MS..=MAX_TTL_MS).contains(&ttl_ms) {
            return Err(BodyError::Rule("key 14.7 ttl_ms is not 1000-900000"));
        }
        Ok(DevBinding {
            node_id: NodeId::from_bytes(id16(need(e, 1, "key 14.1 node_id is missing")?, NODE)?)
                .map_err(|_| BodyError::Rule(NODE))?,
            binding_generation: nonzero(
                need(e, 2, "key 14.2 binding_generation is missing")?,
                "key 14.2 binding_generation is not a uint >= 1",
            )?,
            principal: PrincipalId::from_bytes(id16(
                need(e, 3, "key 14.3 principal is missing")?,
                PRIN,
            )?)
            .map_err(|_| BodyError::Rule(PRIN))?,
            dev_session_id: DevSessionId::from_bytes(id16(
                need(e, 4, "key 14.4 dev_session_id is missing")?,
                SESS,
            )?)
            .map_err(|_| BodyError::Rule(SESS))?,
            development_epoch: nonzero(
                need(e, 5, "key 14.5 development_epoch is missing")?,
                "key 14.5 development_epoch is not a uint >= 1",
            )?,
            grant_id: field(e, 6)
                .map(|g| Id128::from_bytes(id16(g, GRANT)?).map_err(|_| BodyError::Rule(GRANT)))
                .transpose()?,
            ttl_ms,
        })
    }
}

/// Key 14 is present exactly when key 8 is a named `dev.*` operation.
fn check_dev(op: &ChannelOp, dev: Option<&DevBinding>) -> Res<()> {
    let dev_op = matches!(op, ChannelOp::Named(n) if n.starts_with(DEV_OP_PREFIX));
    if dev_op != dev.is_some() {
        return Err(BodyError::Rule(
            "key 14 dev is present exactly for a named dev.* operation",
        ));
    }
    if dev.is_some_and(|d| !(MIN_TTL_MS..=MAX_TTL_MS).contains(&d.ttl_ms)) {
        return Err(BodyError::Rule("key 14.7 ttl_ms is not 1000-900000"));
    }
    Ok(())
}

/// The `channel-response` envelope (§3.11.2 keys 1-6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelResponse {
    /// Key 1: echo of the request's.
    pub request_id: RequestId,
    /// Key 2: 100..=599.
    pub http_status: u16,
    /// Key 3: only with `http_status` ≥ 400; fields 1-7 (module docs).
    pub error: Option<ErrorStatus>,
    /// Key 4.
    pub headers: Vec<(ResponseHeader, String)>,
    /// Key 5.
    pub operation_id: Option<OperationId>,
    /// Key 6.
    pub body: BodyDescriptor,
    /// Key 0.
    pub critical_keys: Vec<u64>,
}

/// The `con.credential.renew` request body (RN-3): `{1: binding_generation, 2: credential_generation, 3: key_epoch,
/// 4: renew_nonce bstr .size 32, 5: pop_sig bstr}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenewRequest {
    /// Key 1.
    pub binding_generation: NonZeroU64,
    /// Key 2: the generation being renewed.
    pub credential_generation: NonZeroU64,
    /// Key 3.
    pub key_epoch: u64,
    /// Key 4: the current `HELLO_ACK` nonce.
    pub renew_nonce: [u8; 32],
    /// Key 5: DER ECDSA P-256 over `nv_stx_identity::cert::renew_digest`, 1..=[`MAX_POP_SIG`] bytes.
    pub pop_sig: Vec<u8>,
    /// Key 0.
    pub critical_keys: Vec<u64>,
}

/// The `con.credential.renew` 200 body (RN-3): `{1: credential_generation, 2: [+ bstr DER, leaf first],
/// 3: credential_not_after uint (Unix s)}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenewResponse {
    /// Key 1: the new generation.
    pub credential_generation: NonZeroU64,
    /// Key 2: at least one non-empty DER certificate, leaf first.
    pub credential_chain: Vec<Vec<u8>>,
    /// Key 3.
    pub credential_not_after: u64,
    /// Key 0.
    pub critical_keys: Vec<u64>,
}

// ---- field rules

fn nonzero(v: &DValue, what: &'static str) -> Res<NonZeroU64> {
    NonZeroU64::new(uint(v, what)?).ok_or(BodyError::Rule(what))
}

fn u32_of(v: &DValue, what: &'static str) -> Res<u32> {
    u32::try_from(uint(v, what)?).map_err(|_| BodyError::Rule(what))
}

fn visible(s: &str) -> bool {
    s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

fn header_safe(s: &str) -> bool {
    s.bytes().all(|b| (0x20..=0x7e).contains(&b) || b == b'\t')
}

fn check_path(p: &str) -> Res<()> {
    if p.len() > MAX_PATH {
        return Err(BodyError::Rule("op path is over 2048 bytes"));
    }
    if !p.starts_with(ROUTE_PREFIX) {
        return Err(BodyError::Rule("op path does not start with /v1/"));
    }
    if !visible(p) || p.contains(['?', '#']) {
        return Err(BodyError::Rule("op path holds a byte it may not hold"));
    }
    if p.split('/').any(|s| s == "." || s == "..") {
        return Err(BodyError::Rule("op path has a dot segment"));
    }
    Ok(())
}

fn check_query(q: &str) -> Res<()> {
    if q.is_empty() || q.len() > MAX_QUERY || !visible(q) || q.contains('#') {
        return Err(BodyError::Rule(
            "op query is empty, over 2048 bytes or not visible ASCII",
        ));
    }
    Ok(())
}

fn check_name(n: &str) -> Res<()> {
    let ok = !n.is_empty()
        && n.len() <= MAX_OP_NAME
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b));
    if ok {
        Ok(())
    } else {
        Err(BodyError::Rule("op name is not 1-64 bytes of [a-z0-9._-]"))
    }
}

fn check_op(op: &ChannelOp) -> Res<()> {
    match op {
        ChannelOp::Http { path, query, .. } => {
            check_path(path)?;
            if let Some(q) = query {
                check_query(q)?;
            }
            Ok(())
        }
        ChannelOp::Named(n) => check_name(n),
    }
}

fn check_operation_key(k: &str) -> Res<()> {
    let ok = (MIN_IDEMPOTENCY_KEY..=MAX_IDEMPOTENCY_KEY).contains(&k.len())
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(&b));
    if ok {
        Ok(())
    } else {
        Err(BodyError::Rule(
            "key 9 operation_key is not 16-128 bytes of [A-Za-z0-9._~-]",
        ))
    }
}

fn check_revision(r: &str) -> Res<()> {
    if r.is_empty() || !header_safe(r) {
        return Err(BodyError::Rule(
            "key 10 expected_revision is empty or not header-safe",
        ));
    }
    Ok(())
}

fn check_ttl(t: u64) -> Res<()> {
    if (MIN_TTL_MS..=MAX_TTL_MS).contains(&t) {
        Ok(())
    } else {
        Err(BodyError::Rule("key 12 ttl_ms is not 1000-900000"))
    }
}

fn check_headers<H: AllowedHeader>(h: &[(H, String)]) -> Res<()> {
    if h.len() > MAX_HEADERS {
        return Err(BodyError::Rule("more than 8 headers"));
    }
    for (i, (name, value)) in h.iter().enumerate() {
        if h.iter().take(i).any(|(n, _)| n == name) {
            return Err(BodyError::Rule("a header name appears twice"));
        }
        if !header_safe(value) {
            return Err(BodyError::Rule("a header value is not header-safe"));
        }
    }
    Ok(())
}

fn check_body(b: &BodyDescriptor) -> Res<()> {
    match b {
        BodyDescriptor::Empty => Ok(()),
        BodyDescriptor::Inline(v) if v.is_empty() => Err(BodyError::Rule(
            "an empty inline body is BodyDescriptor::Empty",
        )),
        BodyDescriptor::Inline(v) if v.len() > MAX_INLINE_BODY => {
            Err(BodyError::Rule("the inline body is over 65536 bytes"))
        }
        BodyDescriptor::Inline(_) => Ok(()),
    }
}

// SEAM-23 INV-CON-41: a listed key this slice does not build is not understood, so key 0 naming it refuses.
fn check_request_critical(critical: &[u64]) -> Res<()> {
    match critical.iter().find(|k| UNBUILT_REQUEST_KEYS.contains(k)) {
        Some(k) => Err(BodyError::UnknownCriticalKey(*k)),
        None => Ok(()),
    }
}

// ---- nested codecs

fn op_value(op: &ChannelOp) -> DValue {
    match op {
        ChannelOp::Http {
            method,
            path,
            query,
        } => {
            let mut m = vec![(u(1), u(method.code())), (u(2), DValue::text(path))];
            if let Some(q) = query {
                m.push((u(3), DValue::text(q)));
            }
            DValue::Map(m)
        }
        ChannelOp::Named(n) => DValue::Map(vec![(u(4), DValue::text(n))]),
    }
}

fn decode_op(v: &DValue) -> Res<ChannelOp> {
    let e = nested_map(v, "key 8 op is not a map")?;
    let http = [1, 2, 3].iter().any(|k| field(e, *k).is_some());
    let op = match (field(e, 4), http) {
        (Some(_), true) => return Err(BodyError::Rule("key 8 op mixes the HTTP and named forms")),
        (Some(n), false) => ChannelOp::Named(text(n, "op name is not text")?.to_owned()),
        (None, _) => {
            let code = uint(need(e, 1, "op has no method")?, "op method is not a uint")?;
            let method = HttpMethod::from_code(code)
                .ok_or(BodyError::Rule("op method is not a known code"))?;
            let path = text(need(e, 2, "op has no path")?, "op path is not text")?.to_owned();
            let query = field(e, 3)
                .map(|q| text(q, "op query is not text").map(str::to_owned))
                .transpose()?;
            ChannelOp::Http {
                method,
                path,
                query,
            }
        }
    };
    check_op(&op)?;
    Ok(op)
}

fn headers_value<H: AllowedHeader>(h: &[(H, String)]) -> DValue {
    DValue::Array(
        h.iter()
            .map(|(n, v)| DValue::Array(vec![DValue::text(n.name()), DValue::text(v)]))
            .collect(),
    )
}

fn decode_headers<H: AllowedHeader>(v: &DValue) -> Res<Vec<(H, String)>> {
    let items = array(v, "headers is not an array")?;
    if items.len() > MAX_HEADERS {
        return Err(BodyError::Rule("more than 8 headers"));
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let [name, value] = array(item, "a header is not an array")? else {
            return Err(BodyError::Rule("a header is not a [name, value] pair"));
        };
        let name = text(name, "a header name is not text")?;
        let h = H::ALL
            .iter()
            .copied()
            .find(|h| h.name() == name)
            .ok_or(BodyError::Rule("a header name is not on the allowlist"))?;
        out.push((h, text(value, "a header value is not text")?.to_owned()));
    }
    check_headers(&out)?;
    Ok(out)
}

fn body_value(b: &BodyDescriptor) -> DValue {
    DValue::Map(vec![(u(1), bytes(b.bytes()))])
}

fn decode_body_descriptor(v: &DValue) -> Res<BodyDescriptor> {
    let e = nested_map(v, "body is not a map")?;
    // SEAM-23 INV-CON-41: owner ruling RN-1, the streamed form is listed but not built; refused, never read as empty
    if field(e, 2).is_some() || field(e, 3).is_some() {
        return Err(BodyError::Rule("the streamed body form is not built"));
    }
    let DValue::Bytes(b) = need(e, 1, "body has no inline key 1")? else {
        return Err(BodyError::Rule("the inline body is not a bstr"));
    };
    let d = if b.is_empty() {
        BodyDescriptor::Empty
    } else {
        BodyDescriptor::Inline(b.clone())
    };
    check_body(&d)?;
    Ok(d)
}

fn check_status(s: &ErrorStatus) -> Res<()> {
    if !(s.params.is_empty()
        && s.partial.is_none()
        && s.origin.is_empty()
        && s.message_id.is_empty()
        && s.vendor.is_empty())
    {
        return Err(BodyError::Rule(
            "error-status fields 8-12 do not cross the channel",
        ));
    }
    if s.code == 0 {
        return Err(BodyError::Rule("error-status code is 0"));
    }
    if s.guard.len() > MAX_GUARD || !visible(&s.guard) {
        return Err(BodyError::Rule(
            "error-status guard is over 64 bytes or not visible ASCII",
        ));
    }
    if let Some(r) = &s.reconcile {
        if !(1..=9).contains(&r.kind) {
            return Err(BodyError::Rule("error-status reconcile kind is not 1-9"));
        }
        if r.id.len() != 8 && r.id.len() != 16 {
            return Err(BodyError::Rule(
                "error-status reconcile id is not 8 or 16 bytes",
            ));
        }
        if !r.digest.is_empty() && r.digest.len() != 32 {
            return Err(BodyError::Rule(
                "error-status reconcile digest is not 32 bytes",
            ));
        }
    }
    Ok(())
}

fn status_value(s: &ErrorStatus) -> DValue {
    let mut m = vec![
        (u(1), u(u64::from(s.code))),
        (u(2), u(u64::from(s.kind))),
        (u(3), u(u64::from(s.retry))),
        (u(4), u(u64::from(s.effect))),
    ];
    if !s.guard.is_empty() {
        m.push((u(5), DValue::text(&s.guard)));
    }
    if s.retry_after_ms != 0 {
        m.push((u(6), u(u64::from(s.retry_after_ms))));
    }
    if let Some(r) = &s.reconcile {
        let mut rm = vec![(u(1), u(u64::from(r.kind))), (u(2), bytes(&r.id))];
        if r.part != 0 {
            rm.push((u(3), u(u64::from(r.part))));
        }
        if !r.digest.is_empty() {
            rm.push((u(4), bytes(&r.digest)));
        }
        if r.attempt != 0 {
            rm.push((u(5), u(u64::from(r.attempt))));
        }
        m.push((u(7), DValue::Map(rm)));
    }
    DValue::Map(m)
}

/// An optional u32 that is never 0 when present (absent is omitted).
fn opt_u32(e: &[(DValue, DValue)], k: u64, what: &'static str) -> Res<u32> {
    match field(e, k) {
        None => Ok(0),
        Some(v) => match u32_of(v, what)? {
            0 => Err(BodyError::Rule(what)),
            n => Ok(n),
        },
    }
}

fn decode_status(v: &DValue) -> Res<ErrorStatus> {
    let e = nested_map(v, "key 3 error is not a map")?;
    let req = |k: u64, what: &'static str| -> Res<u32> { u32_of(need(e, k, what)?, what) };
    let guard = match field(e, 5) {
        None => String::new(),
        Some(g) => {
            let g = text(g, "error-status guard is not text")?;
            if g.is_empty() {
                return Err(BodyError::Rule("error-status guard is present but empty"));
            }
            g.to_owned()
        }
    };
    let reconcile = match field(e, 7) {
        None => None,
        Some(r) => {
            let r = nested_map(r, "error-status reconcile is not a map")?;
            let id = match need(r, 2, "error-status reconcile has no id")? {
                DValue::Bytes(b) => b.clone(),
                _ => return Err(BodyError::Rule("error-status reconcile id is not a bstr")),
            };
            let digest = match field(r, 4) {
                None => Vec::new(),
                Some(d) => {
                    fixed::<32>(d, "error-status reconcile digest is not 32 bytes")?.to_vec()
                }
            };
            Some(WireReconcile {
                kind: u32_of(
                    need(r, 1, "error-status reconcile has no kind")?,
                    "error-status reconcile kind is not a u32",
                )?,
                id,
                part: opt_u32(r, 3, "error-status reconcile part is not a u32 >= 1")?,
                digest,
                attempt: opt_u32(r, 5, "error-status reconcile attempt is not a u32 >= 1")?,
            })
        }
    };
    let s = ErrorStatus {
        code: req(1, "error-status code is not a u32")?,
        kind: req(2, "error-status kind is not a u32")?,
        retry: req(3, "error-status retry is not a u32")?,
        effect: req(4, "error-status effect is not a u32")?,
        guard,
        retry_after_ms: opt_u32(e, 6, "error-status retry_after_ms is not a u32 >= 1")?,
        reconcile,
        ..ErrorStatus::default()
    };
    check_status(&s)?;
    Ok(s)
}

// ---- ChannelRequest

impl ChannelRequest {
    fn check(&self) -> Res<()> {
        check_request_critical(&self.critical_keys)?;
        check_op(&self.op)?;
        if let Some(k) = &self.operation_key {
            check_operation_key(k)?;
        }
        if let Some(r) = &self.expected_revision {
            check_revision(r)?;
        }
        check_headers(&self.headers)?;
        check_ttl(self.ttl_ms)?;
        check_dev(&self.op, self.dev.as_ref())?;
        check_body(&self.body)
    }

    /// Encode the envelope.
    ///
    /// # Errors
    /// `Rule` for a field outside its §3.11.1 bound, `UnknownCriticalKey` for a critical list naming an unknown or
    /// unbuilt key, `Malformed` (`TooLarge`) for an envelope over 64 KiB: the encoder never writes what the decoder
    /// refuses.
    pub fn encode(&self) -> Result<Vec<u8>, BodyError> {
        self.check()?;
        let mut f = vec![
            (u(1), bytes(self.request_id.as_bytes())),
            (u(2), u(self.seq.get())),
            (u(3), bytes(self.target.as_bytes())),
            (u(4), u(self.binding_generation.get())),
            (u(5), u(self.credential_generation.get())),
            (u(6), u(self.delegation_revision)),
            (u(7), u(u64::from(self.action_group.code()))),
            (u(8), op_value(&self.op)),
            (u(11), headers_value(&self.headers)),
            (u(12), u(self.ttl_ms)),
            (u(16), body_value(&self.body)),
        ];
        if let Some(k) = &self.operation_key {
            f.push((u(9), DValue::text(k)));
        }
        if let Some(r) = &self.expected_revision {
            f.push((u(10), DValue::text(r)));
        }
        if let Some(d) = &self.dev {
            f.push((u(14), d.value()));
        }
        encode_body(f, &self.critical_keys, REQUEST_LAST)
    }

    /// Decode a `channel-request` envelope.
    ///
    /// # Errors
    /// `Malformed` (not one `nvstx-dcbor-v1` item, or over 64 KiB), `UnknownCriticalKey`, `UnknownKey` (key 0 or a
    /// non-uint key in a nested map), `Rule` (a missing key, a wrong type, a bound, keys 13/14/15 present, the
    /// streamed body form).
    pub fn decode(bytes_in: &[u8]) -> Result<ChannelRequest, BodyError> {
        let v = decode_value(bytes_in)?;
        let b = body(&v, REQUEST_LAST, "the channel-request is not a map")?;
        check_request_critical(&b.critical)?;
        // SEAM-23 INV-CON-41: owner ruling RN-1, keys 13 on_behalf_of and 15 trace are refused until built
        // (fail closed)
        if UNBUILT_REQUEST_KEYS.iter().any(|k| b.get(*k).is_some()) {
            return Err(BodyError::Rule("keys 13 and 15 are not built"));
        }
        const RID: &str = "key 1 request_id is not a 16-byte ID";
        let request_id =
            RequestId::from_bytes(id16(b.need(1, "key 1 request_id is missing")?, RID)?)
                .map_err(|_| BodyError::Rule(RID))?;
        const TGT: &str = "key 3 target is not a 16-byte ID";
        let target = NodeId::from_bytes(id16(b.need(3, "key 3 target is missing")?, TGT)?)
            .map_err(|_| BodyError::Rule(TGT))?;
        let group = uint(
            b.need(7, "key 7 action_group is missing")?,
            "key 7 is not a uint",
        )?;
        let r = ChannelRequest {
            request_id,
            seq: nonzero(
                b.need(2, "key 2 seq is missing")?,
                "key 2 seq is not a uint >= 1",
            )?,
            target,
            binding_generation: nonzero(
                b.need(4, "key 4 binding_generation is missing")?,
                "key 4 binding_generation is not a uint >= 1",
            )?,
            credential_generation: nonzero(
                b.need(5, "key 5 credential_generation is missing")?,
                "key 5 credential_generation is not a uint >= 1",
            )?,
            delegation_revision: uint(
                b.need(6, "key 6 delegation_revision is missing")?,
                "key 6 is not a uint",
            )?,
            action_group: ActionGroup::from_code(group)
                .ok_or(BodyError::Rule("key 7 is not an action group code"))?,
            op: decode_op(b.need(8, "key 8 op is missing")?)?,
            operation_key: b
                .get(9)
                .map(|k| text(k, "key 9 is not text").map(str::to_owned))
                .transpose()?,
            expected_revision: b
                .get(10)
                .map(|k| text(k, "key 10 is not text").map(str::to_owned))
                .transpose()?,
            headers: decode_headers(b.need(11, "key 11 headers is missing")?)?,
            ttl_ms: uint(
                b.need(12, "key 12 ttl_ms is missing")?,
                "key 12 is not a uint",
            )?,
            dev: b.get(14).map(DevBinding::decode).transpose()?,
            body: decode_body_descriptor(b.need(16, "key 16 body is missing")?)?,
            critical_keys: b.critical.clone(),
        };
        r.check()?;
        Ok(r)
    }
}

// ---- ChannelResponse

impl ChannelResponse {
    fn check(&self) -> Res<()> {
        if !(100..=599).contains(&self.http_status) {
            return Err(BodyError::Rule("key 2 http_status is not 100-599"));
        }
        if let Some(s) = &self.error {
            if self.http_status < 400 {
                return Err(BodyError::Rule(
                    "key 3 error rides with an http_status below 400",
                ));
            }
            check_status(s)?;
        }
        check_headers(&self.headers)?;
        check_body(&self.body)
    }

    /// Encode the envelope.
    ///
    /// # Errors
    /// As [`ChannelRequest::encode`], for the §3.11.2 bounds.
    pub fn encode(&self) -> Result<Vec<u8>, BodyError> {
        self.check()?;
        let mut f = vec![
            (u(1), bytes(self.request_id.as_bytes())),
            (u(2), u(u64::from(self.http_status))),
            (u(4), headers_value(&self.headers)),
            (u(6), body_value(&self.body)),
        ];
        if let Some(s) = &self.error {
            f.push((u(3), status_value(s)));
        }
        if let Some(o) = &self.operation_id {
            f.push((u(5), bytes(o.as_bytes())));
        }
        encode_body(f, &self.critical_keys, RESPONSE_LAST)
    }

    /// Decode a `channel-response` envelope.
    ///
    /// # Errors
    /// As [`ChannelRequest::decode`].
    pub fn decode(bytes_in: &[u8]) -> Result<ChannelResponse, BodyError> {
        let v = decode_value(bytes_in)?;
        let b = body(&v, RESPONSE_LAST, "the channel-response is not a map")?;
        const RID: &str = "key 1 request_id is not a 16-byte ID";
        let request_id =
            RequestId::from_bytes(id16(b.need(1, "key 1 request_id is missing")?, RID)?)
                .map_err(|_| BodyError::Rule(RID))?;
        let status = uint(
            b.need(2, "key 2 http_status is missing")?,
            "key 2 is not a uint",
        )?;
        const OP: &str = "key 5 operation_id is not a 16-byte ID";
        let operation_id = b
            .get(5)
            .map(|o| OperationId::from_bytes(id16(o, OP)?).map_err(|_| BodyError::Rule(OP)))
            .transpose()?;
        let r = ChannelResponse {
            request_id,
            http_status: u16::try_from(status)
                .map_err(|_| BodyError::Rule("key 2 http_status is not 100-599"))?,
            error: b.get(3).map(decode_status).transpose()?,
            headers: decode_headers(b.need(4, "key 4 headers is missing")?)?,
            operation_id,
            body: decode_body_descriptor(b.need(6, "key 6 body is missing")?)?,
            critical_keys: b.critical.clone(),
        };
        r.check()?;
        Ok(r)
    }
}

// ---- delegation bodies (C3; nv-stx3's rulings R-C3-4, R-C3-5)

/// The `con.delegation.update` request body: `{1: [+ uint] approval set (§3.5.3 codes, strictly ascending), 2: uint
/// proposed delegation_revision}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelegationUpdate {
    /// Key 1: the console's approval set, at least one group, strictly ascending.
    pub approval: Vec<ActionGroup>,
    /// Key 2: the card's current revision + 1 (or the current one, an exact replay, R-C3-7).
    pub proposed_revision: NonZeroU64,
    /// Key 0.
    pub critical_keys: Vec<u64>,
}

/// The `con.delegation.update` 200 body: `{1: [* uint] effective set (approval ∩ the card's key-12 ceiling, strictly
/// ascending), 2: uint delegation_revision}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelegationAnswer {
    /// Key 1: possibly empty, strictly ascending.
    pub effective: Vec<ActionGroup>,
    /// Key 2: the card's revision after the update.
    pub delegation_revision: NonZeroU64,
    /// Key 0.
    pub critical_keys: Vec<u64>,
}

fn ascending(g: &[ActionGroup]) -> bool {
    g.windows(2)
        .all(|w| matches!(w, [a, b] if a.code() < b.code()))
}

fn groups_value(g: &[ActionGroup]) -> DValue {
    DValue::Array(g.iter().map(|a| u(u64::from(a.code()))).collect())
}

fn decode_groups(v: &DValue, what: &'static str) -> Res<Vec<ActionGroup>> {
    let g = array(v, what)?
        .iter()
        .map(|c| uint(c, what).and_then(|c| ActionGroup::from_code(c).ok_or(BodyError::Rule(what))))
        .collect::<Res<Vec<_>>>()?;
    if ascending(&g) {
        Ok(g)
    } else {
        Err(BodyError::Rule(what))
    }
}

impl DelegationUpdate {
    fn check(&self) -> Res<()> {
        if self.approval.is_empty() || !ascending(&self.approval) {
            return Err(BodyError::Rule(
                "key 1 approval is not a non-empty strictly ascending set",
            ));
        }
        Ok(())
    }

    /// Encode the body.
    ///
    /// # Errors
    /// `Rule` for an empty or unordered approval set; `UnknownCriticalKey`.
    pub fn encode(&self) -> Result<Vec<u8>, BodyError> {
        self.check()?;
        encode_body(
            vec![
                (u(1), groups_value(&self.approval)),
                (u(2), u(self.proposed_revision.get())),
            ],
            &self.critical_keys,
            DELEGATION_LAST,
        )
    }

    /// Decode a delegation update body.
    ///
    /// # Errors
    /// `Malformed`, `UnknownCriticalKey`, `Rule` (a missing key, an unknown group code, an empty or unordered set, a
    /// revision of 0).
    pub fn decode(bytes_in: &[u8]) -> Result<DelegationUpdate, BodyError> {
        let v = decode_value(bytes_in)?;
        let b = body(&v, DELEGATION_LAST, "the delegation update is not a map")?;
        let r = DelegationUpdate {
            approval: decode_groups(
                b.need(1, "key 1 approval is missing")?,
                "key 1 approval is not a strictly ascending array of group codes",
            )?,
            proposed_revision: nonzero(
                b.need(2, "key 2 proposed_revision is missing")?,
                "key 2 proposed_revision is not a uint >= 1",
            )?,
            critical_keys: b.critical.clone(),
        };
        r.check()?;
        Ok(r)
    }
}

impl DelegationAnswer {
    /// Encode the body.
    ///
    /// # Errors
    /// `Rule` for an unordered set; `UnknownCriticalKey`.
    pub fn encode(&self) -> Result<Vec<u8>, BodyError> {
        if !ascending(&self.effective) {
            return Err(BodyError::Rule("key 1 effective is not strictly ascending"));
        }
        encode_body(
            vec![
                (u(1), groups_value(&self.effective)),
                (u(2), u(self.delegation_revision.get())),
            ],
            &self.critical_keys,
            DELEGATION_LAST,
        )
    }

    /// Decode a delegation answer body.
    ///
    /// # Errors
    /// `Malformed`, `UnknownCriticalKey`, `Rule` (a missing key, an unknown group code, an unordered set, a revision
    /// of 0).
    pub fn decode(bytes_in: &[u8]) -> Result<DelegationAnswer, BodyError> {
        let v = decode_value(bytes_in)?;
        let b = body(&v, DELEGATION_LAST, "the delegation answer is not a map")?;
        Ok(DelegationAnswer {
            effective: decode_groups(
                b.need(1, "key 1 effective is missing")?,
                "key 1 effective is not a strictly ascending array of group codes",
            )?,
            delegation_revision: nonzero(
                b.need(2, "key 2 delegation_revision is missing")?,
                "key 2 delegation_revision is not a uint >= 1",
            )?,
            critical_keys: b.critical.clone(),
        })
    }
}

// ---- renew bodies (RN-3)

impl RenewRequest {
    fn check(&self) -> Res<()> {
        if self.pop_sig.is_empty() || self.pop_sig.len() > MAX_POP_SIG {
            return Err(BodyError::Rule("key 5 pop_sig is not 1-72 bytes"));
        }
        Ok(())
    }

    /// Encode the body.
    ///
    /// # Errors
    /// `Rule` for a `pop_sig` outside 1..=72 bytes; `UnknownCriticalKey`.
    pub fn encode(&self) -> Result<Vec<u8>, BodyError> {
        self.check()?;
        encode_body(
            vec![
                (u(1), u(self.binding_generation.get())),
                (u(2), u(self.credential_generation.get())),
                (u(3), u(self.key_epoch)),
                (u(4), bytes(&self.renew_nonce)),
                (u(5), bytes(&self.pop_sig)),
            ],
            &self.critical_keys,
            RENEW_REQUEST_LAST,
        )
    }

    /// Decode a renew request body.
    ///
    /// # Errors
    /// `Malformed`, `UnknownCriticalKey`, `Rule` (a missing key, a generation of 0, a nonce not 32 bytes, a
    /// `pop_sig` outside 1..=72 bytes).
    pub fn decode(bytes_in: &[u8]) -> Result<RenewRequest, BodyError> {
        let v = decode_value(bytes_in)?;
        let b = body(&v, RENEW_REQUEST_LAST, "the renew request is not a map")?;
        let DValue::Bytes(pop_sig) = b.need(5, "key 5 pop_sig is missing")? else {
            return Err(BodyError::Rule("key 5 pop_sig is not a bstr"));
        };
        let r = RenewRequest {
            binding_generation: nonzero(
                b.need(1, "key 1 binding_generation is missing")?,
                "key 1 binding_generation is not a uint >= 1",
            )?,
            credential_generation: nonzero(
                b.need(2, "key 2 credential_generation is missing")?,
                "key 2 credential_generation is not a uint >= 1",
            )?,
            key_epoch: uint(
                b.need(3, "key 3 key_epoch is missing")?,
                "key 3 is not a uint",
            )?,
            renew_nonce: fixed::<32>(
                b.need(4, "key 4 renew_nonce is missing")?,
                "key 4 renew_nonce is not a 32-byte bstr",
            )?,
            pop_sig: pop_sig.clone(),
            critical_keys: b.critical.clone(),
        };
        r.check()?;
        Ok(r)
    }
}

impl RenewResponse {
    fn check(&self) -> Res<()> {
        if self.credential_chain.is_empty() {
            return Err(BodyError::Rule("key 2 credential_chain is empty"));
        }
        if self.credential_chain.iter().any(Vec::is_empty) {
            return Err(BodyError::Rule("key 2 holds an empty certificate"));
        }
        Ok(())
    }

    /// Encode the body.
    ///
    /// # Errors
    /// `Rule` for an empty chain or an empty certificate; `UnknownCriticalKey`; `Malformed` over 64 KiB.
    pub fn encode(&self) -> Result<Vec<u8>, BodyError> {
        self.check()?;
        encode_body(
            vec![
                (u(1), u(self.credential_generation.get())),
                (
                    u(2),
                    DValue::Array(self.credential_chain.iter().map(|c| bytes(c)).collect()),
                ),
                (u(3), u(self.credential_not_after)),
            ],
            &self.critical_keys,
            RENEW_RESPONSE_LAST,
        )
    }

    /// Decode a renew response body.
    ///
    /// # Errors
    /// `Malformed`, `UnknownCriticalKey`, `Rule` (a missing key, a generation of 0, an empty chain, a chain entry
    /// that is not a non-empty bstr).
    pub fn decode(bytes_in: &[u8]) -> Result<RenewResponse, BodyError> {
        let v = decode_value(bytes_in)?;
        let b = body(&v, RENEW_RESPONSE_LAST, "the renew response is not a map")?;
        let chain = array(
            b.need(2, "key 2 credential_chain is missing")?,
            "key 2 is not an array",
        )?
        .iter()
        .map(|c| match c {
            DValue::Bytes(x) => Ok(x.clone()),
            _ => Err(BodyError::Rule("a key 2 entry is not a bstr")),
        })
        .collect::<Res<Vec<_>>>()?;
        let r = RenewResponse {
            credential_generation: nonzero(
                b.need(1, "key 1 credential_generation is missing")?,
                "key 1 credential_generation is not a uint >= 1",
            )?,
            credential_chain: chain,
            credential_not_after: uint(
                b.need(3, "key 3 credential_not_after is missing")?,
                "key 3 is not a uint",
            )?,
            critical_keys: b.critical.clone(),
        };
        r.check()?;
        Ok(r)
    }
}

/// §3.13: the card's notice before it closes the channel of a binding it no longer holds (§3.6.2, §3.7.1, §3.7.3).
pub const BINDING_RELEASED_OP: &str = "con.binding.released";
/// [`BindingReleased`]'s highest key.
const BINDING_RELEASED_LAST: u64 = 1;

/// §3.13 (0.5): why the card released its binding, `con.binding.released` key 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseReason {
    /// 1: a completed transfer (§3.7.1).
    Transferred,
    /// 2: a local revocation (§3.6.2).
    Revoked,
    /// 3: a local unregister (§3.7.3).
    Removed,
}

impl ReleaseReason {
    /// The reason's code.
    pub const fn code(self) -> u64 {
        match self {
            ReleaseReason::Transferred => 1,
            ReleaseReason::Revoked => 2,
            ReleaseReason::Removed => 3,
        }
    }

    /// The reason of `code`; `None` outside 1-3 (§3.6.2: the console changes nothing and audits it).
    pub const fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(ReleaseReason::Transferred),
            2 => Some(ReleaseReason::Revoked),
            3 => Some(ReleaseReason::Removed),
            _ => None,
        }
    }
}

/// The `con.binding.released` body `{1: reason}` (§3.13, 0.5 [PROPOSED]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BindingReleased {
    /// Key 1.
    pub reason: ReleaseReason,
    /// Key 0.
    pub critical_keys: Vec<u64>,
}

impl BindingReleased {
    /// Encode the body.
    ///
    /// # Errors
    /// `UnknownCriticalKey`.
    pub fn encode(&self) -> Result<Vec<u8>, BodyError> {
        encode_body(
            vec![(u(1), u(self.reason.code()))],
            &self.critical_keys,
            BINDING_RELEASED_LAST,
        )
    }

    /// Decode a `con.binding.released` body.
    ///
    /// # Errors
    /// `Malformed`, `UnknownCriticalKey`, `Rule` (no key 1, or a reason outside 1-3).
    pub fn decode(bytes_in: &[u8]) -> Result<BindingReleased, BodyError> {
        let v = decode_value(bytes_in)?;
        let b = body(&v, BINDING_RELEASED_LAST, "the release notice is not a map")?;
        let code = uint(
            b.need(1, "key 1 reason is missing")?,
            "key 1 reason is not a uint",
        )?;
        Ok(BindingReleased {
            reason: ReleaseReason::from_code(code)
                .ok_or(BodyError::Rule("key 1 reason is not 1, 2 or 3"))?,
            critical_keys: b.critical.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    /// §3.13's `{1: reason}`: the deterministic bytes are a one-entry map (0xA1) of uint 1 to uint 1-3, written out
    /// by hand from RFC 8949 §3.1 (major 5, 0, then two small uints); every reason round-trips, and a reason outside
    /// 1-3, a missing key 1 and an unknown key are refused.
    #[test]
    fn binding_released_body_is_one_small_map_and_refuses_other_reasons() {
        for (reason, byte) in [
            (ReleaseReason::Transferred, 1u8),
            (ReleaseReason::Revoked, 2),
            (ReleaseReason::Removed, 3),
        ] {
            let b = BindingReleased {
                reason,
                critical_keys: Vec::new(),
            };
            let bytes = b.encode().unwrap();
            assert_eq!(bytes, vec![0xA1, 0x01, byte]);
            assert_eq!(BindingReleased::decode(&bytes).unwrap(), b);
        }
        // reason 0 and 4, no key 1
        for bad in [vec![0xA1, 0x01, 0x00], vec![0xA1, 0x01, 0x04], vec![0xA0]] {
            assert!(BindingReleased::decode(&bad).is_err(), "{bad:02x?}");
        }
        // SEAM-23 INV-CON-41: an unknown key 2 is ignored while unlisted ({1: 3, 2: 1}) and refused once key 0 lists
        // it ({0: [2], 1: 3, 2: 1})
        assert_eq!(
            BindingReleased::decode(&[0xA2, 0x01, 0x03, 0x02, 0x01])
                .unwrap()
                .reason,
            ReleaseReason::Removed
        );
        assert_eq!(
            BindingReleased::decode(&[0xA3, 0x00, 0x81, 0x02, 0x01, 0x03, 0x02, 0x01]),
            Err(BodyError::UnknownCriticalKey(2))
        );
        assert_eq!(BINDING_RELEASED_OP, "con.binding.released");
    }

    #[test]
    fn renew_operation_key_shape() {
        assert!(is_renew_operation_key(
            "con-renew-0123456789abcdef0123456789abcdef"
        ));
        assert!(!is_renew_operation_key(
            "con-renew-0123456789ABCDEF0123456789abcdef"
        ));
        assert!(!is_renew_operation_key(
            "con-renew-0123456789abcdef0123456789abcde"
        ));
        assert!(!is_renew_operation_key(
            "con-renaw-0123456789abcdef0123456789abcdef"
        ));
    }

    #[test]
    fn http_method_codes_round_trip() {
        for m in HttpMethod::ALL {
            assert_eq!(HttpMethod::from_code(m.code()), Some(m));
        }
        assert_eq!(HttpMethod::from_code(0), None);
        assert_eq!(HttpMethod::from_code(7), None);
    }

    #[test]
    fn delegation_bodies_round_trip_and_refuse_unordered_empty_or_unknown_sets() {
        use nv_stx_dcbor::encode;
        let rev = NonZeroU64::new(2).unwrap();
        let up = DelegationUpdate {
            approval: vec![ActionGroup::Observe, ActionGroup::Dev],
            proposed_revision: rev,
            critical_keys: vec![],
        };
        assert_eq!(DelegationUpdate::decode(&up.encode().unwrap()).unwrap(), up);
        let ans = DelegationAnswer {
            effective: vec![],
            delegation_revision: rev,
            critical_keys: vec![],
        };
        assert_eq!(
            DelegationAnswer::decode(&ans.encode().unwrap()).unwrap(),
            ans
        );
        for bad in [
            vec![],
            vec![ActionGroup::Dev, ActionGroup::Observe],
            vec![ActionGroup::Dev, ActionGroup::Dev],
        ] {
            let up = DelegationUpdate {
                approval: bad,
                ..up.clone()
            };
            assert!(up.encode().is_err(), "{up:?}");
        }
        let raw = |groups: Vec<u64>, rev: u64| {
            encode(&DValue::Map(vec![
                (u(1), DValue::Array(groups.into_iter().map(u).collect())),
                (u(2), u(rev)),
            ]))
            .unwrap()
        };
        assert!(DelegationUpdate::decode(&raw(vec![1, 7], 2)).is_ok());
        for (g, r) in [(vec![1, 9], 2), (vec![7, 1], 2), (vec![], 2), (vec![1], 0)] {
            assert!(
                DelegationUpdate::decode(&raw(g.clone(), r)).is_err(),
                "{g:?} {r}"
            );
        }
        assert_eq!(
            console_op_group(DELEGATION_UPDATE_OP),
            Some(ActionGroup::Observe)
        );
        assert_eq!(
            console_op_group(TRANSFER_OFFER_OP),
            Some(ActionGroup::Transfer)
        );
        assert_eq!(console_op_group(RENEW_OP), None);
    }
}

// ---- dev.capabilities.get (WP-D1-01 T6c)

/// The `dev.capabilities.get` 200 body (nv-stx3's T6c ruling): `{1: [* tstr] ops, 2: [* uint] debug, 3: [* tstr]
/// faults}`, each strictly ascending (sorted, no repeats) and at most [`MAX_DEV_CAPABILITIES`] long; `ops` are the
/// `dev.*` operations this card build serves, `debug` its SEAM-17 `DebugCapability` codes, `faults` its named
/// failpoints.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DevCapabilities {
    /// Key 1: every name starts with `dev.` and is at most [`MAX_OP_NAME`] bytes.
    pub ops: Vec<String>,
    /// Key 2.
    pub debug: Vec<u64>,
    /// Key 3: 1-[`MAX_OP_NAME`] bytes each.
    pub faults: Vec<String>,
    /// Key 0.
    pub critical_keys: Vec<u64>,
}

fn strictly_ascending<T: Ord>(v: &[T]) -> bool {
    v.windows(2).all(|w| matches!(w, [a, b] if a < b))
}

impl DevCapabilities {
    fn check(&self) -> Res<()> {
        let names_ok = |v: &[String]| {
            v.len() <= MAX_DEV_CAPABILITIES
                && strictly_ascending(v)
                && v.iter().all(|n| !n.is_empty() && n.len() <= MAX_OP_NAME)
        };
        if !names_ok(&self.ops) || !self.ops.iter().all(|n| n.starts_with(DEV_OP_PREFIX)) {
            return Err(BodyError::Rule(
                "key 1 ops is not a strictly ascending list of dev.* names",
            ));
        }
        if self.debug.len() > MAX_DEV_CAPABILITIES || !strictly_ascending(&self.debug) {
            return Err(BodyError::Rule(
                "key 2 debug is not a strictly ascending list of codes",
            ));
        }
        if !names_ok(&self.faults) {
            return Err(BodyError::Rule(
                "key 3 faults is not a strictly ascending list of names",
            ));
        }
        Ok(())
    }

    /// Encode the body.
    ///
    /// # Errors
    /// `Rule` for a list that is unordered, repeats, is too long or holds a bad name; `UnknownCriticalKey`.
    pub fn encode(&self) -> Result<Vec<u8>, BodyError> {
        self.check()?;
        let names =
            |v: &[String]| DValue::Array(v.iter().map(|n| DValue::Text(n.clone())).collect());
        encode_body(
            vec![
                (u(1), names(&self.ops)),
                (
                    u(2),
                    DValue::Array(self.debug.iter().map(|c| u(*c)).collect()),
                ),
                (u(3), names(&self.faults)),
            ],
            &self.critical_keys,
            DEV_CAPABILITIES_LAST,
        )
    }

    /// Decode a `dev.capabilities.get` answer.
    ///
    /// # Errors
    /// `Malformed`, `UnknownCriticalKey`, `Rule` (a missing key, a wrong type, a list breaking the encode rules).
    pub fn decode(bytes_in: &[u8]) -> Result<DevCapabilities, BodyError> {
        let v = decode_value(bytes_in)?;
        let b = body(
            &v,
            DEV_CAPABILITIES_LAST,
            "the capabilities answer is not a map",
        )?;
        let names = |k: u64, missing: &'static str, what: &'static str| -> Res<Vec<String>> {
            array(b.need(k, missing)?, what)?
                .iter()
                .map(|n| text(n, what).map(str::to_owned))
                .collect()
        };
        let r = DevCapabilities {
            ops: names(
                1,
                "key 1 ops is missing",
                "key 1 ops is not an array of text",
            )?,
            debug: array(
                b.need(2, "key 2 debug is missing")?,
                "key 2 debug is not an array",
            )?
            .iter()
            .map(|c| uint(c, "key 2 debug is not an array of uints"))
            .collect::<Res<Vec<_>>>()?,
            faults: names(
                3,
                "key 3 faults is missing",
                "key 3 faults is not an array of text",
            )?,
            critical_keys: b.critical.clone(),
        };
        r.check()?;
        Ok(r)
    }
}

// ---- dev.state.snapshot (WP-D1-01 T6d)

/// The `dev.state.snapshot` 200 body (nv-stx3's T6 ruling (5)): `{1: binding_generation, 2: credential_generation,
/// 3: delegation_revision, 4: key_epoch, 5: mode (the SEAM-19 code, 0-4), 6: development_epoch, 7: journal_high_seq,
/// ? 8: loaded_core (32-byte SHA-256)}`, all uints as the card reads them at the request; key 8 is absent while the
/// card does not know its loaded core.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevStateSnapshot {
    /// Key 1.
    pub binding_generation: NonZeroU64,
    /// Key 2.
    pub credential_generation: NonZeroU64,
    /// Key 3.
    pub delegation_revision: u64,
    /// Key 4.
    pub key_epoch: u64,
    /// Key 5.
    pub mode: crate::hello::ModeCode,
    /// Key 6.
    pub development_epoch: NonZeroU64,
    /// Key 7.
    pub journal_high_seq: u64,
    /// Key 8.
    pub loaded_core: Option<ArtifactDigest>,
    /// Key 0.
    pub critical_keys: Vec<u64>,
}

impl DevStateSnapshot {
    /// Encode the body.
    ///
    /// # Errors
    /// `UnknownCriticalKey`.
    pub fn encode(&self) -> Result<Vec<u8>, BodyError> {
        let mut m = vec![
            (u(1), u(self.binding_generation.get())),
            (u(2), u(self.credential_generation.get())),
            (u(3), u(self.delegation_revision)),
            (u(4), u(self.key_epoch)),
            (u(5), u(self.mode.code())),
            (u(6), u(self.development_epoch.get())),
            (u(7), u(self.journal_high_seq)),
        ];
        if let Some(d) = &self.loaded_core {
            m.push((u(8), bytes(d.as_bytes())));
        }
        encode_body(m, &self.critical_keys, DEV_STATE_LAST)
    }

    /// Decode a `dev.state.snapshot` answer.
    ///
    /// # Errors
    /// `Malformed`, `UnknownCriticalKey`, `Rule` (a missing key, a generation or epoch of 0, a mode outside 0-4, a
    /// digest that is not 32 bytes).
    pub fn decode(bytes_in: &[u8]) -> Result<DevStateSnapshot, BodyError> {
        let v = decode_value(bytes_in)?;
        let b = body(&v, DEV_STATE_LAST, "the state snapshot is not a map")?;
        Ok(DevStateSnapshot {
            binding_generation: nonzero(
                b.need(1, "key 1 binding_generation is missing")?,
                "key 1 binding_generation is not a uint >= 1",
            )?,
            credential_generation: nonzero(
                b.need(2, "key 2 credential_generation is missing")?,
                "key 2 credential_generation is not a uint >= 1",
            )?,
            delegation_revision: uint(
                b.need(3, "key 3 delegation_revision is missing")?,
                "key 3 delegation_revision is not a uint",
            )?,
            key_epoch: uint(
                b.need(4, "key 4 key_epoch is missing")?,
                "key 4 key_epoch is not a uint",
            )?,
            mode: crate::hello::ModeCode::from_code(uint(
                b.need(5, "key 5 mode is missing")?,
                "key 5 mode is not a uint",
            )?)
            .ok_or(BodyError::Rule("key 5 mode is not 0-4"))?,
            development_epoch: nonzero(
                b.need(6, "key 6 development_epoch is missing")?,
                "key 6 development_epoch is not a uint >= 1",
            )?,
            journal_high_seq: uint(
                b.need(7, "key 7 journal_high_seq is missing")?,
                "key 7 journal_high_seq is not a uint",
            )?,
            loaded_core: b
                .get(8)
                .map(|d| {
                    fixed::<32>(d, "key 8 loaded_core is not a 32-byte digest").map(ArtifactDigest)
                })
                .transpose()?,
            critical_keys: b.critical.clone(),
        })
    }
}

// ---- dev.processes.list (S2.11 WP-D1-11)
//
// The 200 body: `{1: processes [* process]}`, `process = {1: instance tstr, 2: state tstr, 3: running_release
// bstr(32) / null, 4: up_for_s uint / null}`, at most [`MAX_DEV_PROCESSES`] entries, strictly ascending by instance (so
// one set has one encoding). Keys 3 and 4 are required and `null` when the card has no value (no session up), never
// omitted. Providers only in this build: the card lists its hosted provider instances; plugin workers are not listed.
// An entry is a nested map under owner ruling R-C1, as every read answer's: an unsigned-integer key above 4 is ignored,
// key 0 or a key that is not an unsigned integer is refused.

/// The most entries of a `dev.processes.list` answer (the card's hosted set is a fixed table, well below this).
pub const MAX_DEV_PROCESSES: usize = 64;

/// One process of a `dev.processes.list` answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevProcess {
    /// Key 1: the instance name, [`valid_instance`].
    pub instance: String,
    /// Key 2: its state word as the card's services list reports it (`running`, `unavailable`, `not_installed`, ...),
    /// [`valid_instance`]'s form.
    pub state: String,
    /// Key 3: the admitted release digest of the session up now; `None` (`null`) without one.
    pub running_release: Option<ArtifactDigest>,
    /// Key 4: whole seconds since that session came up; `None` (`null`) without one.
    pub up_for_s: Option<u64>,
}

/// The `dev.processes.list` 200 body: the card's hosted provider processes (providers only in this build).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DevProcesses {
    /// Key 1, strictly ascending by instance.
    pub processes: Vec<DevProcess>,
    /// Key 0.
    pub critical_keys: Vec<u64>,
}

impl DevProcesses {
    fn check(&self) -> Res<()> {
        if self.processes.len() > MAX_DEV_PROCESSES {
            return Err(BodyError::Rule("key 1 processes has too many entries"));
        }
        if !self
            .processes
            .windows(2)
            .all(|w| matches!(w, [a, b] if a.instance < b.instance))
        {
            return Err(BodyError::Rule(
                "key 1 processes is not strictly ascending by instance",
            ));
        }
        if !self
            .processes
            .iter()
            .all(|p| valid_instance(&p.instance) && valid_instance(&p.state))
        {
            return Err(BodyError::Rule(
                "a process instance or state is not 1-64 bytes of [a-z0-9._-]",
            ));
        }
        Ok(())
    }

    /// Encode the body.
    ///
    /// # Errors
    /// `Rule` for too many entries, entries out of order or repeated, or a bad instance or state; `UnknownCriticalKey`.
    pub fn encode(&self) -> Result<Vec<u8>, BodyError> {
        self.check()?;
        let entry = |p: &DevProcess| {
            DValue::Map(vec![
                (u(1), DValue::Text(p.instance.clone())),
                (u(2), DValue::Text(p.state.clone())),
                (
                    u(3),
                    p.running_release
                        .as_ref()
                        .map_or(DValue::Null, |d| bytes(d.as_bytes())),
                ),
                (u(4), p.up_for_s.map_or(DValue::Null, u)),
            ])
        };
        encode_body(
            vec![(
                u(1),
                DValue::Array(self.processes.iter().map(entry).collect()),
            )],
            &self.critical_keys,
            DEV_PROCESSES_LAST,
        )
    }

    /// Decode a `dev.processes.list` answer.
    ///
    /// # Errors
    /// `Malformed`, `UnknownCriticalKey`, `UnknownKey` (key 0 or a key that is not an unsigned integer in an entry),
    /// `Rule` (a missing key, a wrong type, a digest that is not 32 bytes, a list breaking the encode rules).
    pub fn decode(bytes_in: &[u8]) -> Result<DevProcesses, BodyError> {
        let v = decode_value(bytes_in)?;
        let b = body(&v, DEV_PROCESSES_LAST, "the processes answer is not a map")?;
        let processes = array(
            b.need(1, "key 1 processes is missing")?,
            "key 1 processes is not an array",
        )?
        .iter()
        .map(|p| {
            let e = nested_map(p, "a process is not a map")?;
            Ok(DevProcess {
                instance: text(
                    need(e, 1, "a process has no instance")?,
                    "a process instance is not text",
                )?
                .to_owned(),
                state: text(
                    need(e, 2, "a process has no state")?,
                    "a process state is not text",
                )?
                .to_owned(),
                running_release: match need(e, 3, "a process has no running_release")? {
                    DValue::Null => None,
                    d => Some(ArtifactDigest(fixed::<32>(
                        d,
                        "a process running_release is not a 32-byte digest or null",
                    )?)),
                },
                up_for_s: match need(e, 4, "a process has no up_for_s")? {
                    DValue::Null => None,
                    s => Some(uint(s, "a process up_for_s is not a uint or null")?),
                },
            })
        })
        .collect::<Res<Vec<_>>>()?;
        let r = DevProcesses {
            processes,
            critical_keys: b.critical.clone(),
        };
        r.check()?;
        Ok(r)
    }
}

// ---- dev.faults.arm (WP-D1-11)
//
// The request body carries the SEAM-17 §3.18.6 fault fields plus the console's `D/faults` `seq`, with the same forms
// and bounds as the PDK console's `D/faults` create (the console's validators, moved here so the card and the console
// share one copy):
//
// `{1: seq uint 1..=u32::MAX, 2: failpoint tstr, 3: target {1: node_id id128, 2: service tstr, ? 3: instance tstr},
//   4: action {1: code, ? 2: arg}, 5: trigger {1: code, ? 2: arg, ? 3: seed uint}, 6: lifetime {1: max_hits uint,
//   2: expires_ms uint}, 7: cleanup uint}`
//
// - action codes (the §3.18.6 table order): 1 `delay` (arg ms, 1-60000), 2 `error` (arg the SEAM-20 code name, tstr
//   `[A-Z][A-Z0-9_]{0,63}`), 3 `kill_process`, 4 `drop_connection`, 5 `exhaust_budget` (arg resource, tstr 1-64
//   `[a-z0-9._-]`), 6 `withhold_destination`, 7 `reorder` (arg window, 1-1024), 8 `crash`; a code without an argument
//   carries no key 2.
// - trigger codes: 1 `always`, 2 `nth` (arg n, 1-1000000), 3 `probability` (arg p, the exact decimal text, never a
//   float, in (0, 1] with at most 6 fraction digits; key 3 the seed, required), 4 `after` (arg ms, 1-3600000); only
//   `probability` carries key 3.
// - cleanup codes: 1 `auto`, 2 `on_session_stop`. Required on the wire, so each value has one encoding (the console's
//   JSON default `auto` is filled before the body is built).
// - The nested maps refuse an unknown key, as key 14 `dev` does: they carry authority (a fault armed on a card), so a
//   new key comes with a new feature bit.
//
// The decoder checks every form and bound except two, which the card checks itself, in its order, after the target
// (SEAM-17 §3.18.6; the card's refusal order): the lifetime bounds ([`FaultLifetime::within_bounds`]) and the
// failpoint form ([`valid_failpoint`]). The encoder refuses exactly what the decoder refuses, so a card test can
// carry a body that is out of those two bounds; [`DevFaultArm::validate`] checks all of it (the console's create).
//
// The 200 body: `{1: armed_id uint >= 1, 2: expires_in_ms uint 0..=3600000, 3: state uint (1 armed)}`.

/// A failpoint name's longest form, in bytes.
pub const MAX_FAILPOINT_LEN: usize = 128;
/// The longest part of a failpoint name, in bytes.
pub const MAX_FAILPOINT_PART_LEN: usize = 64;
/// The longest target `service`, target `instance` and `exhaust_budget` resource, in bytes.
pub const MAX_FAULT_NAME_LEN: usize = 64;
/// `delay{ms}`, milliseconds.
pub const FAULT_DELAY_MS: std::ops::RangeInclusive<u64> = 1..=60_000;
/// `reorder{window}`, events.
pub const FAULT_REORDER_WINDOW: std::ops::RangeInclusive<u64> = 1..=1024;
/// `nth{n}`.
pub const FAULT_NTH: std::ops::RangeInclusive<u64> = 1..=1_000_000;
/// `after{ms}`, milliseconds.
pub const FAULT_AFTER_MS: std::ops::RangeInclusive<u64> = 1..=3_600_000;
/// `lifetime.max_hits`.
pub const FAULT_MAX_HITS: std::ops::RangeInclusive<u64> = 1..=1_000_000;
/// `lifetime.expires_ms`, milliseconds ("bounded; ≤ 1 h", SEAM-17 §3.18.6).
pub const FAULT_EXPIRES_MS: std::ops::RangeInclusive<u64> = 1..=3_600_000;
/// The most fraction digits of a `probability` `p`.
pub const MAX_P_FRACTION_DIGITS: usize = 6;

/// A failpoint name, `<domain>.<step>.<point>` (per SEAM-17 §3.18.6): three dot-separated parts, each 1-64 bytes of
/// `[a-z0-9_]` starting with a letter, 1-128 bytes in all. The form only: whether the loaded build registers the name
/// is the card's to know.
pub fn valid_failpoint(s: &str) -> bool {
    let part = |p: &str| {
        (1..=MAX_FAILPOINT_PART_LEN).contains(&p.len())
            && p.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
            && p.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    };
    let mut parts = s.split('.');
    (1..=MAX_FAILPOINT_LEN).contains(&s.len())
        && matches!(
            (parts.next(), parts.next(), parts.next(), parts.next()),
            (Some(a), Some(b), Some(c), None) if part(a) && part(b) && part(c)
        )
}

/// Whether `s` is 1-[`MAX_FAULT_NAME_LEN`] bytes, its first byte passes `first` and every byte passes `rest`.
fn fault_name(s: &str, first: impl Fn(u8) -> bool, rest: impl Fn(u8) -> bool) -> bool {
    (1..=MAX_FAULT_NAME_LEN).contains(&s.len())
        && s.bytes().next().is_some_and(first)
        && s.bytes().all(rest)
}

/// `[a-z0-9._-]`.
fn name_byte(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
}

/// A target's `service`: 1-64 bytes of `[a-z0-9._@-]` starting with a letter.
pub fn valid_service(s: &str) -> bool {
    fault_name(s, |b| b.is_ascii_lowercase(), |b| name_byte(b) || b == b'@')
}

/// A target's `instance`, an `exhaust_budget` resource: 1-64 bytes of `[a-z0-9._-]`.
pub fn valid_instance(s: &str) -> bool {
    fault_name(s, name_byte, name_byte)
}

/// An `error` action's code, in the form of a SEAM-20 code name: `[A-Z][A-Z0-9_]{0,63}`. The form only.
pub fn valid_error_code(s: &str) -> bool {
    fault_name(
        s,
        |b| b.is_ascii_uppercase(),
        |b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_',
    )
}

/// A `probability` trigger's `p`, an exact decimal string, never a float: `^(0(\.[0-9]{1,6})?|1(\.0{1,6})?)$` and
/// strictly above 0 (so `0`, `0.0` … `0.000000` are refused; `1` and `1.0` … `1.000000` are accepted).
pub fn valid_probability(p: &str) -> bool {
    let (int, frac) = match p.split_once('.') {
        None => (p, None),
        Some((i, f)) => (i, Some(f)),
    };
    let digits = |f: &str| {
        (1..=MAX_P_FRACTION_DIGITS).contains(&f.len()) && f.bytes().all(|b| b.is_ascii_digit())
    };
    match (int, frac) {
        ("0", Some(f)) => digits(f) && f.bytes().any(|b| b != b'0'),
        ("1", None) => true,
        ("1", Some(f)) => digits(f) && f.bytes().all(|b| b == b'0'),
        _ => false,
    }
}

/// A fault's `target` (key 3): one card, one service on it and, optionally, one instance of that service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FaultTarget {
    /// Key 1.
    pub node_id: NodeId,
    /// Key 2: [`valid_service`].
    pub service: String,
    /// Key 3: [`valid_instance`].
    pub instance: Option<String>,
}

/// A fault's `action` (key 4; SEAM-17 §3.18.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FaultAction {
    /// Code 1: `delay{ms}`, [`FAULT_DELAY_MS`].
    Delay {
        /// Milliseconds.
        ms: u64,
    },
    /// Code 2: `error{code}`, [`valid_error_code`].
    Error {
        /// A SEAM-20 code name.
        code: String,
    },
    /// Code 3.
    KillProcess,
    /// Code 4.
    DropConnection,
    /// Code 5: `exhaust_budget{resource}`, [`valid_instance`].
    ExhaustBudget {
        /// The budget's resource name.
        resource: String,
    },
    /// Code 6.
    WithholdDestination,
    /// Code 7: `reorder{window}`, [`FAULT_REORDER_WINDOW`].
    Reorder {
        /// Events.
        window: u64,
    },
    /// Code 8.
    Crash,
}

/// A fault's `trigger` (key 5; SEAM-17 §3.18.6, seeded for reproducibility).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FaultTrigger {
    /// Code 1.
    Always,
    /// Code 2: `nth{n}`, [`FAULT_NTH`].
    Nth {
        /// The hit that fires.
        n: u64,
    },
    /// Code 3: `probability{p, seed}`, [`valid_probability`].
    Probability {
        /// The exact decimal text as sent.
        p: String,
        /// The seed.
        seed: u64,
    },
    /// Code 4: `after{ms}`, [`FAULT_AFTER_MS`].
    After {
        /// Milliseconds.
        ms: u64,
    },
}

/// A fault's `lifetime` (key 6; SEAM-17 §3.18.6, "bounded; ≤ 1 h"): both members required.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FaultLifetime {
    /// Key 1: [`FAULT_MAX_HITS`].
    pub max_hits: u64,
    /// Key 2: [`FAULT_EXPIRES_MS`], relative to the card's receipt of the request.
    pub expires_ms: u64,
}

impl FaultLifetime {
    /// Whether both members are within their bounds (the card's own check, after the target).
    pub fn within_bounds(&self) -> bool {
        FAULT_MAX_HITS.contains(&self.max_hits) && FAULT_EXPIRES_MS.contains(&self.expires_ms)
    }
}

/// A fault's `cleanup` (key 7; SEAM-17 §3.18.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultCleanup {
    /// Code 1.
    Auto,
    /// Code 2.
    OnSessionStop,
}

impl FaultCleanup {
    /// The wire code.
    pub const fn code(self) -> u64 {
        match self {
            Self::Auto => 1,
            Self::OnSessionStop => 2,
        }
    }

    /// The cleanup of wire code `c`.
    pub fn from_code(c: u64) -> Option<Self> {
        match c {
            1 => Some(Self::Auto),
            2 => Some(Self::OnSessionStop),
            _ => None,
        }
    }
}

/// The `dev.faults.arm` request body (see the section comment above).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevFaultArm {
    /// Key 1: the console's `D/faults` `seq` within the development session (key 14.4).
    pub seq: std::num::NonZeroU32,
    /// Key 2: [`valid_failpoint`] (checked by the card, not the decoder).
    pub failpoint: String,
    /// Key 3.
    pub target: FaultTarget,
    /// Key 4.
    pub action: FaultAction,
    /// Key 5.
    pub trigger: FaultTrigger,
    /// Key 6: [`FaultLifetime::within_bounds`] (checked by the card, not the decoder).
    pub lifetime: FaultLifetime,
    /// Key 7.
    pub cleanup: FaultCleanup,
    /// Key 8 (S2.13 PR-3): whose writes a storage failpoint may catch; required for a point of process
    /// `nv-stx-storage` and absent otherwise (the card's check).
    pub selector: Option<FaultSelector>,
    /// Key 0.
    pub critical_keys: Vec<u64>,
}

/// The longest [`FaultSelector::key_prefix`], in bytes.
pub const MAX_FAULT_KEY_PREFIX: usize = 1024;

/// A storage fault's `selector` (key 8; S2.13 PR-3, nv-stx's SEAM-05 §3.29 condition 3): the namespace and bucket the
/// write must be in and its object key's prefix (1..=[`MAX_FAULT_KEY_PREFIX`] bytes). `Debug` prints the prefix's
/// length only.
#[derive(Clone, PartialEq, Eq)]
pub struct FaultSelector {
    /// Key 1.
    pub namespace_id: nv_stx_types::id::NamespaceId,
    /// Key 2.
    pub bucket_id: nv_stx_types::id::BucketId,
    /// Key 3.
    pub key_prefix: Vec<u8>,
}

impl core::fmt::Debug for FaultSelector {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FaultSelector")
            .field("namespace_id", &self.namespace_id)
            .field("bucket_id", &self.bucket_id)
            .field("key_prefix_len", &self.key_prefix.len())
            .finish()
    }
}

/// Refuses an entry of a fault's nested map outside keys `1..=last` (an unknown key there is refused, never ignored).
fn strict_map<'a>(
    v: &'a DValue,
    last: u64,
    not_a_map: &'static str,
) -> Res<&'a [(DValue, DValue)]> {
    let e = nested_map(v, not_a_map)?;
    if e.iter()
        .any(|(k, _)| !matches!(k, DValue::Uint(n) if (1..=last).contains(n)))
    {
        return Err(BodyError::UnknownKey);
    }
    Ok(e)
}

impl FaultAction {
    const fn code(&self) -> u64 {
        match self {
            Self::Delay { .. } => 1,
            Self::Error { .. } => 2,
            Self::KillProcess => 3,
            Self::DropConnection => 4,
            Self::ExhaustBudget { .. } => 5,
            Self::WithholdDestination => 6,
            Self::Reorder { .. } => 7,
            Self::Crash => 8,
        }
    }

    fn within_bounds(&self) -> bool {
        match self {
            Self::Delay { ms } => FAULT_DELAY_MS.contains(ms),
            Self::Error { code } => valid_error_code(code),
            Self::ExhaustBudget { resource } => valid_instance(resource),
            Self::Reorder { window } => FAULT_REORDER_WINDOW.contains(window),
            Self::KillProcess | Self::DropConnection | Self::WithholdDestination | Self::Crash => {
                true
            }
        }
    }

    fn value(&self) -> DValue {
        let mut m = vec![(u(1), u(self.code()))];
        match self {
            Self::Delay { ms } => m.push((u(2), u(*ms))),
            Self::Reorder { window } => m.push((u(2), u(*window))),
            Self::Error { code } => m.push((u(2), DValue::Text(code.clone()))),
            Self::ExhaustBudget { resource } => m.push((u(2), DValue::Text(resource.clone()))),
            Self::KillProcess | Self::DropConnection | Self::WithholdDestination | Self::Crash => {}
        }
        DValue::Map(m)
    }

    fn decode(v: &DValue) -> Res<FaultAction> {
        const ARG: &str =
            "key 4.2 is missing, of the wrong type, or present for an action without an argument";
        let e = strict_map(v, 2, "key 4 action is not a map")?;
        let code = uint(
            need(e, 1, "key 4.1 action code is missing")?,
            "key 4.1 is not a uint",
        )?;
        let arg = field(e, 2);
        let n = || arg.ok_or(BodyError::Rule(ARG)).and_then(|a| uint(a, ARG));
        let t = || {
            arg.ok_or(BodyError::Rule(ARG))
                .and_then(|a| text(a, ARG))
                .map(str::to_owned)
        };
        let none = |a: FaultAction| {
            if arg.is_some() {
                Err(BodyError::Rule(ARG))
            } else {
                Ok(a)
            }
        };
        let a = match code {
            1 => FaultAction::Delay { ms: n()? },
            2 => FaultAction::Error { code: t()? },
            3 => none(FaultAction::KillProcess)?,
            4 => none(FaultAction::DropConnection)?,
            5 => FaultAction::ExhaustBudget { resource: t()? },
            6 => none(FaultAction::WithholdDestination)?,
            7 => FaultAction::Reorder { window: n()? },
            8 => none(FaultAction::Crash)?,
            _ => return Err(BodyError::Rule("key 4.1 action code is not 1-8")),
        };
        Ok(a)
    }
}

impl FaultTrigger {
    const fn code(&self) -> u64 {
        match self {
            Self::Always => 1,
            Self::Nth { .. } => 2,
            Self::Probability { .. } => 3,
            Self::After { .. } => 4,
        }
    }

    fn within_bounds(&self) -> bool {
        match self {
            Self::Always => true,
            Self::Nth { n } => FAULT_NTH.contains(n),
            Self::Probability { p, seed: _ } => valid_probability(p),
            Self::After { ms } => FAULT_AFTER_MS.contains(ms),
        }
    }

    fn value(&self) -> DValue {
        let mut m = vec![(u(1), u(self.code()))];
        match self {
            Self::Always => {}
            Self::Nth { n } => m.push((u(2), u(*n))),
            Self::After { ms } => m.push((u(2), u(*ms))),
            Self::Probability { p, seed } => {
                m.push((u(2), DValue::Text(p.clone())));
                m.push((u(3), u(*seed)));
            }
        }
        DValue::Map(m)
    }

    fn decode(v: &DValue) -> Res<FaultTrigger> {
        const ARG: &str =
            "key 5.2 is missing, of the wrong type, or present for a trigger without an argument";
        const SEED: &str =
            "key 5.3 seed is missing, not a uint, or present for a trigger other than probability";
        let e = strict_map(v, 3, "key 5 trigger is not a map")?;
        let code = uint(
            need(e, 1, "key 5.1 trigger code is missing")?,
            "key 5.1 is not a uint",
        )?;
        let (arg, seed) = (field(e, 2), field(e, 3));
        if seed.is_some() != (code == 3) {
            return Err(BodyError::Rule(SEED));
        }
        let n = || arg.ok_or(BodyError::Rule(ARG)).and_then(|a| uint(a, ARG));
        let t = match code {
            1 if arg.is_none() => FaultTrigger::Always,
            2 => FaultTrigger::Nth { n: n()? },
            3 => FaultTrigger::Probability {
                p: text(arg.ok_or(BodyError::Rule(ARG))?, ARG)?.to_owned(),
                seed: uint(seed.ok_or(BodyError::Rule(SEED))?, SEED)?,
            },
            4 => FaultTrigger::After { ms: n()? },
            1 => return Err(BodyError::Rule(ARG)),
            _ => return Err(BodyError::Rule("key 5.1 trigger code is not 1-4")),
        };
        Ok(t)
    }
}

impl DevFaultArm {
    /// The forms and bounds the decoder checks: everything but the lifetime bounds and the failpoint form.
    fn check_shape(&self) -> Res<()> {
        if !valid_service(&self.target.service) {
            return Err(BodyError::Rule(
                "key 3.2 service is not 1-64 bytes of [a-z0-9._@-] starting with a letter",
            ));
        }
        if !self.target.instance.as_deref().is_none_or(valid_instance) {
            return Err(BodyError::Rule(
                "key 3.3 instance is not 1-64 bytes of [a-z0-9._-]",
            ));
        }
        if !self.action.within_bounds() {
            return Err(BodyError::Rule("key 4 action argument is out of bounds"));
        }
        if !self.trigger.within_bounds() {
            return Err(BodyError::Rule("key 5 trigger argument is out of bounds"));
        }
        if self
            .selector
            .as_ref()
            .is_some_and(|s| !(1..=MAX_FAULT_KEY_PREFIX).contains(&s.key_prefix.len()))
        {
            return Err(BodyError::Rule("key 8.3 key_prefix is not 1-1024 bytes"));
        }
        Ok(())
    }

    /// Every form and bound of the body, the two the card checks itself included (the console's create).
    ///
    /// # Errors
    /// `Rule` naming the first member out of its form or bounds.
    pub fn validate(&self) -> Result<(), BodyError> {
        self.check_shape()?;
        if !self.lifetime.within_bounds() {
            return Err(BodyError::Rule(
                "key 6 lifetime is not max_hits 1-1000000 and expires_ms 1-3600000",
            ));
        }
        if !valid_failpoint(&self.failpoint) {
            return Err(BodyError::Rule(
                "key 2 failpoint is not <domain>.<step>.<point>",
            ));
        }
        Ok(())
    }

    /// Encode the body.
    ///
    /// # Errors
    /// `Rule` for what the decoder refuses (a service, instance, action or trigger out of its form or bounds);
    /// `UnknownCriticalKey`.
    pub fn encode(&self) -> Result<Vec<u8>, BodyError> {
        self.check_shape()?;
        let mut target = vec![
            (u(1), bytes(self.target.node_id.as_bytes())),
            (u(2), DValue::Text(self.target.service.clone())),
        ];
        if let Some(i) = &self.target.instance {
            target.push((u(3), DValue::Text(i.clone())));
        }
        let mut fields = vec![
            (u(1), u(u64::from(self.seq.get()))),
            (u(2), DValue::Text(self.failpoint.clone())),
            (u(3), DValue::Map(target)),
            (u(4), self.action.value()),
            (u(5), self.trigger.value()),
            (
                u(6),
                DValue::Map(vec![
                    (u(1), u(self.lifetime.max_hits)),
                    (u(2), u(self.lifetime.expires_ms)),
                ]),
            ),
            (u(7), u(self.cleanup.code())),
        ];
        if let Some(s) = &self.selector {
            fields.push((
                u(8),
                DValue::Map(vec![
                    (u(1), bytes(s.namespace_id.as_bytes())),
                    (u(2), bytes(s.bucket_id.as_bytes())),
                    (u(3), bytes(&s.key_prefix)),
                ]),
            ));
        }
        encode_body(fields, &self.critical_keys, DEV_FAULT_ARM_LAST)
    }

    /// Decode a `dev.faults.arm` request body.
    ///
    /// # Errors
    /// `Malformed`, `UnknownCriticalKey`, `UnknownKey` (a nested map's unknown key), `Rule` (a missing key, a wrong
    /// type, a `seq` of 0 or above `u32::MAX`, a node ID that is not 16 bytes or all zero, an unknown code, a
    /// service, instance, action or trigger out of its form or bounds). The lifetime bounds and the failpoint form
    /// are left to the caller ([`FaultLifetime::within_bounds`], [`valid_failpoint`]).
    pub fn decode(bytes_in: &[u8]) -> Result<DevFaultArm, BodyError> {
        const NODE: &str = "key 3.1 node_id is not a 16-byte ID";
        let v = decode_value(bytes_in)?;
        let b = body(&v, DEV_FAULT_ARM_LAST, "the fault arm body is not a map")?;
        let seq = u32::try_from(uint(
            b.need(1, "key 1 seq is missing")?,
            "key 1 seq is not a uint",
        )?)
        .ok()
        .and_then(std::num::NonZeroU32::new)
        .ok_or(BodyError::Rule("key 1 seq is not 1..=u32::MAX"))?;
        let t = strict_map(
            b.need(3, "key 3 target is missing")?,
            3,
            "key 3 target is not a map",
        )?;
        let target = FaultTarget {
            node_id: NodeId::from_bytes(id16(need(t, 1, "key 3.1 node_id is missing")?, NODE)?)
                .map_err(|_| BodyError::Rule(NODE))?,
            service: text(
                need(t, 2, "key 3.2 service is missing")?,
                "key 3.2 is not text",
            )?
            .to_owned(),
            instance: field(t, 3)
                .map(|i| text(i, "key 3.3 is not text").map(str::to_owned))
                .transpose()?,
        };
        let l = strict_map(
            b.need(6, "key 6 lifetime is missing")?,
            2,
            "key 6 lifetime is not a map",
        )?;
        let r = DevFaultArm {
            seq,
            failpoint: text(
                b.need(2, "key 2 failpoint is missing")?,
                "key 2 failpoint is not text",
            )?
            .to_owned(),
            target,
            action: FaultAction::decode(b.need(4, "key 4 action is missing")?)?,
            trigger: FaultTrigger::decode(b.need(5, "key 5 trigger is missing")?)?,
            lifetime: FaultLifetime {
                max_hits: uint(
                    need(l, 1, "key 6.1 max_hits is missing")?,
                    "key 6.1 is not a uint",
                )?,
                expires_ms: uint(
                    need(l, 2, "key 6.2 expires_ms is missing")?,
                    "key 6.2 is not a uint",
                )?,
            },
            cleanup: FaultCleanup::from_code(uint(
                b.need(7, "key 7 cleanup is missing")?,
                "key 7 cleanup is not a uint",
            )?)
            .ok_or(BodyError::Rule("key 7 cleanup is not 1-2"))?,
            selector: b.get(8).map(FaultSelector::decode).transpose()?,
            critical_keys: b.critical.clone(),
        };
        r.check_shape()?;
        Ok(r)
    }
}

impl FaultSelector {
    /// Key 8's map: exactly keys 1-3, two 16-byte IDs and the prefix bytes (its length is `check_shape`'s).
    fn decode(v: &DValue) -> Res<Self> {
        const NS: &str = "key 8.1 namespace_id is not a 16-byte ID";
        const BK: &str = "key 8.2 bucket_id is not a 16-byte ID";
        let s = strict_map(v, 3, "key 8 selector is not a map")?;
        let DValue::Bytes(prefix) = need(s, 3, "key 8.3 key_prefix is missing")? else {
            return Err(BodyError::Rule("key 8.3 key_prefix is not bytes"));
        };
        Ok(Self {
            namespace_id: nv_stx_types::id::NamespaceId::from_bytes(id16(
                need(s, 1, "key 8.1 namespace_id is missing")?,
                NS,
            )?)
            .map_err(|_| BodyError::Rule(NS))?,
            bucket_id: nv_stx_types::id::BucketId::from_bytes(id16(
                need(s, 2, "key 8.2 bucket_id is missing")?,
                BK,
            )?)
            .map_err(|_| BodyError::Rule(BK))?,
            key_prefix: prefix.clone(),
        })
    }
}

/// The `dev.faults.arm` answer's `state` (key 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultArmState {
    /// Code 1: the fault is in the card's armed registry.
    Armed,
}

impl FaultArmState {
    /// The wire code.
    pub const fn code(self) -> u64 {
        match self {
            Self::Armed => 1,
        }
    }

    /// The state of wire code `c`.
    pub fn from_code(c: u64) -> Option<Self> {
        match c {
            1 => Some(Self::Armed),
            _ => None,
        }
    }
}

/// The `dev.faults.arm` 200 body: `{1: armed_id, 2: expires_in_ms, 3: state}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevFaultArmed {
    /// Key 1: the card's ID of the armed entry, unique within the agent process; a repeat of the same arm answers
    /// the same ID.
    pub armed_id: NonZeroU64,
    /// Key 2: the time left before the entry's monotonic deadline, in milliseconds, at the answer (0..=3 600 000).
    pub expires_in_ms: u64,
    /// Key 3.
    pub state: FaultArmState,
    /// Key 0.
    pub critical_keys: Vec<u64>,
}

impl DevFaultArmed {
    /// Encode the body.
    ///
    /// # Errors
    /// `Rule` for an `expires_in_ms` above 3 600 000; `UnknownCriticalKey`.
    pub fn encode(&self) -> Result<Vec<u8>, BodyError> {
        if self.expires_in_ms > *FAULT_EXPIRES_MS.end() {
            return Err(BodyError::Rule("key 2 expires_in_ms is above 3600000"));
        }
        encode_body(
            vec![
                (u(1), u(self.armed_id.get())),
                (u(2), u(self.expires_in_ms)),
                (u(3), u(self.state.code())),
            ],
            &self.critical_keys,
            DEV_FAULT_ARMED_LAST,
        )
    }

    /// Decode a `dev.faults.arm` answer.
    ///
    /// # Errors
    /// `Malformed`, `UnknownCriticalKey`, `Rule` (a missing key, an `armed_id` of 0, an `expires_in_ms` above
    /// 3 600 000, an unknown state).
    pub fn decode(bytes_in: &[u8]) -> Result<DevFaultArmed, BodyError> {
        let v = decode_value(bytes_in)?;
        let b = body(
            &v,
            DEV_FAULT_ARMED_LAST,
            "the fault arm answer is not a map",
        )?;
        let expires_in_ms = uint(
            b.need(2, "key 2 expires_in_ms is missing")?,
            "key 2 expires_in_ms is not a uint",
        )?;
        if expires_in_ms > *FAULT_EXPIRES_MS.end() {
            return Err(BodyError::Rule("key 2 expires_in_ms is above 3600000"));
        }
        Ok(DevFaultArmed {
            armed_id: nonzero(
                b.need(1, "key 1 armed_id is missing")?,
                "key 1 armed_id is not a uint >= 1",
            )?,
            expires_in_ms,
            state: FaultArmState::from_code(uint(
                b.need(3, "key 3 state is missing")?,
                "key 3 state is not a uint",
            )?)
            .ok_or(BodyError::Rule("key 3 state is not 1 (armed)"))?,
            critical_keys: b.critical.clone(),
        })
    }
}

// ---- dev.faults.disarm (S2.13 WP-D1-13)
//
// The request body: `{1: seq uint 1..=u32::MAX}`, the console's `D/faults` `seq` the development session (key 14.4)
// armed. The 200 body: `{1: state uint, 2: hits uint}`: state 1 `disarmed` (the entry was live and is gone now), 2
// `ended` (it had already ended at its `max_hits` or its deadline; the card kept its count), 3 `absent` (the card holds
// no entry under that key: never armed on this card, already disarmed, or dropped by a mode change, a workspace reset or
// a restart); `hits` is the entry's hit count (0 when absent).

/// The `dev.faults.disarm` request body (see the section comment above).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevFaultDisarm {
    /// Key 1: the console's `D/faults` `seq` within the development session.
    pub seq: std::num::NonZeroU32,
    /// Key 0.
    pub critical_keys: Vec<u64>,
}

impl DevFaultDisarm {
    /// Encode the body.
    ///
    /// # Errors
    /// `UnknownCriticalKey`.
    pub fn encode(&self) -> Result<Vec<u8>, BodyError> {
        encode_body(
            vec![(u(1), u(u64::from(self.seq.get())))],
            &self.critical_keys,
            DEV_FAULT_DISARM_LAST,
        )
    }

    /// Decode a `dev.faults.disarm` request body.
    ///
    /// # Errors
    /// `Malformed`, `UnknownCriticalKey`, `Rule` (a missing key, a `seq` of 0 or above `u32::MAX`).
    pub fn decode(bytes_in: &[u8]) -> Result<DevFaultDisarm, BodyError> {
        let v = decode_value(bytes_in)?;
        let b = body(
            &v,
            DEV_FAULT_DISARM_LAST,
            "the fault disarm body is not a map",
        )?;
        let seq = u32::try_from(uint(
            b.need(1, "key 1 seq is missing")?,
            "key 1 seq is not a uint",
        )?)
        .ok()
        .and_then(std::num::NonZeroU32::new)
        .ok_or(BodyError::Rule("key 1 seq is not 1..=u32::MAX"))?;
        Ok(DevFaultDisarm {
            seq,
            critical_keys: b.critical.clone(),
        })
    }
}

/// The `dev.faults.disarm` answer's `state` (key 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultDisarmState {
    /// Code 1: the entry was live; it is gone now.
    Disarmed,
    /// Code 2: the entry had already ended (its `max_hits` or its deadline); its record is gone now.
    Ended,
    /// Code 3: the card holds no entry under the key.
    Absent,
}

impl FaultDisarmState {
    /// The wire code.
    pub const fn code(self) -> u64 {
        match self {
            Self::Disarmed => 1,
            Self::Ended => 2,
            Self::Absent => 3,
        }
    }

    /// The state of wire code `c`.
    pub fn from_code(c: u64) -> Option<Self> {
        match c {
            1 => Some(Self::Disarmed),
            2 => Some(Self::Ended),
            3 => Some(Self::Absent),
            _ => None,
        }
    }
}

/// The `dev.faults.disarm` 200 body: `{1: state, 2: hits}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevFaultDisarmed {
    /// Key 1.
    pub state: FaultDisarmState,
    /// Key 2: the entry's hits (0 when [`FaultDisarmState::Absent`]).
    pub hits: u64,
    /// Key 0.
    pub critical_keys: Vec<u64>,
}

impl DevFaultDisarmed {
    /// Encode the body.
    ///
    /// # Errors
    /// `Rule` for hits on an absent entry; `UnknownCriticalKey`.
    pub fn encode(&self) -> Result<Vec<u8>, BodyError> {
        if self.state == FaultDisarmState::Absent && self.hits != 0 {
            return Err(BodyError::Rule("key 2 hits is not 0 for an absent entry"));
        }
        encode_body(
            vec![(u(1), u(self.state.code())), (u(2), u(self.hits))],
            &self.critical_keys,
            DEV_FAULT_DISARMED_LAST,
        )
    }

    /// Decode a `dev.faults.disarm` answer.
    ///
    /// # Errors
    /// `Malformed`, `UnknownCriticalKey`, `Rule` (a missing key, an unknown state, hits on an absent entry).
    pub fn decode(bytes_in: &[u8]) -> Result<DevFaultDisarmed, BodyError> {
        let v = decode_value(bytes_in)?;
        let b = body(
            &v,
            DEV_FAULT_DISARMED_LAST,
            "the fault disarm answer is not a map",
        )?;
        let state = FaultDisarmState::from_code(uint(
            b.need(1, "key 1 state is missing")?,
            "key 1 state is not a uint",
        )?)
        .ok_or(BodyError::Rule("key 1 state is not 1-3"))?;
        let hits = uint(
            b.need(2, "key 2 hits is missing")?,
            "key 2 hits is not a uint",
        )?;
        if state == FaultDisarmState::Absent && hits != 0 {
            return Err(BodyError::Rule("key 2 hits is not 0 for an absent entry"));
        }
        Ok(DevFaultDisarmed {
            state,
            hits,
            critical_keys: b.critical.clone(),
        })
    }
}

/// The `dev.workspace.reset|reseed` request body: `{1: generation}`, the console's new workspace generation of the
/// development session (key 14.4), at least 2 (generation 1 is a session's first workspace).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevWorkspaceReset {
    /// Key 1.
    pub generation: NonZeroU64,
    /// Key 0.
    pub critical_keys: Vec<u64>,
}

impl DevWorkspaceReset {
    /// Encode the body.
    ///
    /// # Errors
    /// `Rule` for a generation below 2; `UnknownCriticalKey`.
    pub fn encode(&self) -> Result<Vec<u8>, BodyError> {
        if self.generation.get() < 2 {
            return Err(BodyError::Rule("key 1 generation is below 2"));
        }
        encode_body(
            vec![(u(1), u(self.generation.get()))],
            &self.critical_keys,
            DEV_WORKSPACE_RESET_LAST,
        )
    }

    /// Decode a `dev.workspace.reset|reseed` body.
    ///
    /// # Errors
    /// `Malformed`, `UnknownCriticalKey`, `Rule` (a missing key or a generation below 2).
    pub fn decode(bytes_in: &[u8]) -> Result<DevWorkspaceReset, BodyError> {
        let v = decode_value(bytes_in)?;
        let b = body(
            &v,
            DEV_WORKSPACE_RESET_LAST,
            "the workspace reset body is not a map",
        )?;
        let generation = nonzero(
            b.need(1, "key 1 generation is missing")?,
            "key 1 generation is not a uint >= 1",
        )?;
        if generation.get() < 2 {
            return Err(BodyError::Rule("key 1 generation is below 2"));
        }
        Ok(DevWorkspaceReset {
            generation,
            critical_keys: b.critical.clone(),
        })
    }
}

/// The `dev.workspace.reset|reseed` 200 body: `{1: generation, 2: faults_cleared, 3: fixtures_reseeded}`. The card
/// applied `generation`: it dropped the session's `faults_cleared` armed failpoints (its disposable state on the card)
/// and reseeded `fixtures_reseeded` synthetic fixtures (always 0 for `reset`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevWorkspaceResult {
    /// Key 1: the generation applied, the request's.
    pub generation: NonZeroU64,
    /// Key 2.
    pub faults_cleared: u64,
    /// Key 3.
    pub fixtures_reseeded: u64,
    /// Key 0.
    pub critical_keys: Vec<u64>,
}

impl DevWorkspaceResult {
    /// Encode the body.
    ///
    /// # Errors
    /// `UnknownCriticalKey`.
    pub fn encode(&self) -> Result<Vec<u8>, BodyError> {
        encode_body(
            vec![
                (u(1), u(self.generation.get())),
                (u(2), u(self.faults_cleared)),
                (u(3), u(self.fixtures_reseeded)),
            ],
            &self.critical_keys,
            DEV_WORKSPACE_RESULT_LAST,
        )
    }

    /// Decode a `dev.workspace.reset|reseed` answer.
    ///
    /// # Errors
    /// `Malformed`, `UnknownCriticalKey`, `Rule` (a missing key or a generation of 0).
    pub fn decode(bytes_in: &[u8]) -> Result<DevWorkspaceResult, BodyError> {
        let v = decode_value(bytes_in)?;
        let b = body(
            &v,
            DEV_WORKSPACE_RESULT_LAST,
            "the workspace reset answer is not a map",
        )?;
        Ok(DevWorkspaceResult {
            generation: nonzero(
                b.need(1, "key 1 generation is missing")?,
                "key 1 generation is not a uint >= 1",
            )?,
            faults_cleared: uint(
                b.need(2, "key 2 faults_cleared is missing")?,
                "key 2 faults_cleared is not a uint",
            )?,
            fixtures_reseeded: uint(
                b.need(3, "key 3 fixtures_reseeded is missing")?,
                "key 3 fixtures_reseeded is not a uint",
            )?,
            critical_keys: b.critical.clone(),
        })
    }
}

// ---- dev.dumps.capture and dev.dumps.list (S2.11 slice 2, WP-D1-11)
//
// The capture request: `{1: installation_id bstr(16)}`. Its 200 body: `{1: capture_id bstr(16), 2: size uint,
// 3: sha256 bstr(32), 4: truncated_bytes uint}`, the core file's size and SHA-256 and the readable bytes the size cap
// left out. The list's 200 body: `{1: dumps [* dump], 2: omitted uint}`, `dump = {1: capture_id bstr(16),
// 2: installation_id bstr(16), 3: instance tstr, 4: size uint, 5: truncated_bytes uint, 6: unreadable_segments uint,
// 7: development_epoch uint}`, at most [`MAX_DEV_DUMPS`] entries strictly ascending by capture ID (one set, one
// encoding), `omitted` the labels the bound left out. An entry is a nested map under owner ruling R-C1, as every read
// answer's: an unsigned-integer key above 7 is ignored, key 0 or a key that is not an unsigned integer is refused.

/// The most entries of a `dev.dumps.list` answer.
pub const MAX_DEV_DUMPS: usize = 64;

/// The `dev.dumps.capture` request body: the installation whose provider process is dumped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevDumpCapture {
    /// Key 1.
    pub installation_id: InstallationId,
    /// Key 0.
    pub critical_keys: Vec<u64>,
}

impl DevDumpCapture {
    /// Encode the body.
    ///
    /// # Errors
    /// `UnknownCriticalKey`.
    pub fn encode(&self) -> Result<Vec<u8>, BodyError> {
        encode_body(
            vec![(u(1), bytes(self.installation_id.as_bytes()))],
            &self.critical_keys,
            DEV_DUMP_CAPTURE_LAST,
        )
    }

    /// Decode a `dev.dumps.capture` body.
    ///
    /// # Errors
    /// `Malformed`, `UnknownCriticalKey`, `Rule` (a missing key or an ID that is not a 16-byte installation ID).
    pub fn decode(bytes_in: &[u8]) -> Result<DevDumpCapture, BodyError> {
        const IN: &str = "key 1 installation_id is not a 16-byte installation ID";
        let v = decode_value(bytes_in)?;
        let b = body(
            &v,
            DEV_DUMP_CAPTURE_LAST,
            "the dump capture body is not a map",
        )?;
        let installation_id =
            InstallationId::from_bytes(id16(b.need(1, "key 1 installation_id is missing")?, IN)?)
                .map_err(|_| BodyError::Rule(IN))?;
        Ok(DevDumpCapture {
            installation_id,
            critical_keys: b.critical.clone(),
        })
    }
}

/// The `dev.dumps.capture` 200 body: the capture the card wrote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevDumpCaptured {
    /// Key 1.
    pub capture_id: CaptureId,
    /// Key 2: the core file's size in bytes.
    pub size: u64,
    /// Key 3: the core file's SHA-256.
    pub sha256: [u8; 32],
    /// Key 4: readable bytes the size cap left out.
    pub truncated_bytes: u64,
    /// Key 0.
    pub critical_keys: Vec<u64>,
}

impl DevDumpCaptured {
    /// Encode the body.
    ///
    /// # Errors
    /// `UnknownCriticalKey`.
    pub fn encode(&self) -> Result<Vec<u8>, BodyError> {
        encode_body(
            vec![
                (u(1), bytes(self.capture_id.as_bytes())),
                (u(2), u(self.size)),
                (u(3), bytes(&self.sha256)),
                (u(4), u(self.truncated_bytes)),
            ],
            &self.critical_keys,
            DEV_DUMP_CAPTURED_LAST,
        )
    }

    /// Decode a `dev.dumps.capture` answer.
    ///
    /// # Errors
    /// `Malformed`, `UnknownCriticalKey`, `Rule` (a missing key, a wrong type, an ID or digest of the wrong size).
    pub fn decode(bytes_in: &[u8]) -> Result<DevDumpCaptured, BodyError> {
        const CP: &str = "key 1 capture_id is not a 16-byte capture ID";
        let v = decode_value(bytes_in)?;
        let b = body(
            &v,
            DEV_DUMP_CAPTURED_LAST,
            "the dump capture answer is not a map",
        )?;
        Ok(DevDumpCaptured {
            capture_id: CaptureId::from_bytes(id16(b.need(1, "key 1 capture_id is missing")?, CP)?)
                .map_err(|_| BodyError::Rule(CP))?,
            size: uint(
                b.need(2, "key 2 size is missing")?,
                "key 2 size is not a uint",
            )?,
            sha256: fixed::<32>(
                b.need(3, "key 3 sha256 is missing")?,
                "key 3 sha256 is not 32 bytes",
            )?,
            truncated_bytes: uint(
                b.need(4, "key 4 truncated_bytes is missing")?,
                "key 4 truncated_bytes is not a uint",
            )?,
            critical_keys: b.critical.clone(),
        })
    }
}

/// One capture of a `dev.dumps.list` answer, from its capture label.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevDump {
    /// Key 1.
    pub capture_id: CaptureId,
    /// Key 2: the installation whose provider process was dumped.
    pub installation_id: InstallationId,
    /// Key 3: its provider instance, [`valid_instance`].
    pub instance: String,
    /// Key 4: the core file's size in bytes (0 when the core file is gone).
    pub size: u64,
    /// Key 5: readable bytes the size cap left out.
    pub truncated_bytes: u64,
    /// Key 6: mappings whose read failed or came back short (each left empty in the core).
    pub unreadable_segments: u64,
    /// Key 7: the development epoch the capture was taken in.
    pub development_epoch: NonZeroU64,
    /// Key 8 (S2.11 slice 3): what the capture holds; absent reads as [`CaptureKind::Core`].
    pub kind: CaptureKind,
}

/// What a listed capture holds (key 8 of a dump entry): `"core"` or `"profile"`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CaptureKind {
    /// A controlled core dump (`dev.dumps.capture`).
    #[default]
    Core,
    /// A CPU profile (`dev.profiles.start`).
    Profile,
}

impl CaptureKind {
    /// The wire text.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::Profile => "profile",
        }
    }
}

/// The `dev.dumps.list` 200 body.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DevDumps {
    /// Key 1, strictly ascending by capture ID.
    pub dumps: Vec<DevDump>,
    /// Key 2: labels the [`MAX_DEV_DUMPS`] bound left out.
    pub omitted: u64,
    /// Key 0.
    pub critical_keys: Vec<u64>,
}

impl DevDumps {
    fn check(&self) -> Res<()> {
        if self.dumps.len() > MAX_DEV_DUMPS {
            return Err(BodyError::Rule("key 1 dumps has too many entries"));
        }
        if !self
            .dumps
            .windows(2)
            .all(|w| matches!(w, [a, b] if a.capture_id.as_bytes() < b.capture_id.as_bytes()))
        {
            return Err(BodyError::Rule(
                "key 1 dumps is not strictly ascending by capture_id",
            ));
        }
        if !self.dumps.iter().all(|d| valid_instance(&d.instance)) {
            return Err(BodyError::Rule(
                "a dump instance is not 1-64 bytes of [a-z0-9._-]",
            ));
        }
        Ok(())
    }

    /// Encode the body.
    ///
    /// # Errors
    /// `Rule` for too many entries, entries out of order or repeated, or a bad instance; `UnknownCriticalKey`.
    pub fn encode(&self) -> Result<Vec<u8>, BodyError> {
        self.check()?;
        let entry = |d: &DevDump| {
            DValue::Map(vec![
                (u(1), bytes(d.capture_id.as_bytes())),
                (u(2), bytes(d.installation_id.as_bytes())),
                (u(3), DValue::Text(d.instance.clone())),
                (u(4), u(d.size)),
                (u(5), u(d.truncated_bytes)),
                (u(6), u(d.unreadable_segments)),
                (u(7), u(d.development_epoch.get())),
                (u(8), DValue::Text(d.kind.as_str().to_owned())),
            ])
        };
        encode_body(
            vec![
                (u(1), DValue::Array(self.dumps.iter().map(entry).collect())),
                (u(2), u(self.omitted)),
            ],
            &self.critical_keys,
            DEV_DUMPS_LAST,
        )
    }

    /// Decode a `dev.dumps.list` answer.
    ///
    /// # Errors
    /// `Malformed`, `UnknownCriticalKey`, `UnknownKey` (key 0 or a key that is not an unsigned integer in an entry),
    /// `Rule` (a missing key, a wrong type, an ID of the wrong size, a list breaking the encode rules).
    pub fn decode(bytes_in: &[u8]) -> Result<DevDumps, BodyError> {
        const CP: &str = "a dump capture_id is not a 16-byte capture ID";
        const IN: &str = "a dump installation_id is not a 16-byte installation ID";
        let v = decode_value(bytes_in)?;
        let b = body(&v, DEV_DUMPS_LAST, "the dumps answer is not a map")?;
        let dumps = array(
            b.need(1, "key 1 dumps is missing")?,
            "key 1 dumps is not an array",
        )?
        .iter()
        .map(|d| {
            let e = nested_map(d, "a dump is not a map")?;
            Ok(DevDump {
                capture_id: CaptureId::from_bytes(id16(
                    need(e, 1, "a dump has no capture_id")?,
                    CP,
                )?)
                .map_err(|_| BodyError::Rule(CP))?,
                installation_id: InstallationId::from_bytes(id16(
                    need(e, 2, "a dump has no installation_id")?,
                    IN,
                )?)
                .map_err(|_| BodyError::Rule(IN))?,
                instance: text(
                    need(e, 3, "a dump has no instance")?,
                    "a dump instance is not text",
                )?
                .to_owned(),
                size: uint(
                    need(e, 4, "a dump has no size")?,
                    "a dump size is not a uint",
                )?,
                truncated_bytes: uint(
                    need(e, 5, "a dump has no truncated_bytes")?,
                    "a dump truncated_bytes is not a uint",
                )?,
                unreadable_segments: uint(
                    need(e, 6, "a dump has no unreadable_segments")?,
                    "a dump unreadable_segments is not a uint",
                )?,
                development_epoch: nonzero(
                    need(e, 7, "a dump has no development_epoch")?,
                    "a dump development_epoch is not a uint >= 1",
                )?,
                kind: match crate::cbor::field(e, 8) {
                    None => CaptureKind::Core,
                    Some(k) => match text(k, "a dump kind is not text")? {
                        "core" => CaptureKind::Core,
                        "profile" => CaptureKind::Profile,
                        _ => return Err(BodyError::Rule("a dump kind is not core or profile")),
                    },
                },
            })
        })
        .collect::<Res<Vec<_>>>()?;
        let r = DevDumps {
            dumps,
            omitted: uint(
                b.need(2, "key 2 omitted is missing")?,
                "key 2 omitted is not a uint",
            )?,
            critical_keys: b.critical.clone(),
        };
        r.check()?;
        Ok(r)
    }
}

// ---- dev.dumps.fetch (S2.11 slice 2b, WP-D1-11)
//
// The request: `{1: capture_id bstr(16), 2: offset uint, 3: length uint}`, `length` 1..=[`MAX_DEV_DUMP_CHUNK`]. Its
// 200 body: `{1: offset uint, 2: data bstr, 3: total uint, ?4: sha256 bstr(32)}`: `data` the core file's bytes from
// `offset` (at most `length`, fewer only at the end, none at or past it), `total` the file's size when read, and
// `sha256` only in the answer at offset 0: the core's SHA-256 as the card's `tel.capture.created` record holds it, which
// the client checks the whole file against.

/// The most bytes one `dev.dumps.fetch` answer carries: inside [`MAX_INLINE_BODY`] with its keys.
pub const MAX_DEV_DUMP_CHUNK: u64 = 60 * 1024;

/// The `dev.dumps.fetch` request body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevDumpFetch {
    /// Key 1.
    pub capture_id: CaptureId,
    /// Key 2: the first byte.
    pub offset: u64,
    /// Key 3: 1..=[`MAX_DEV_DUMP_CHUNK`].
    pub length: u64,
    /// Key 0.
    pub critical_keys: Vec<u64>,
}

impl DevDumpFetch {
    fn check(&self) -> Res<()> {
        if self.length == 0 || self.length > MAX_DEV_DUMP_CHUNK {
            return Err(BodyError::Rule("key 3 length is not 1..=61440"));
        }
        Ok(())
    }

    /// Encode the body.
    ///
    /// # Errors
    /// `Rule` for a length outside 1..=[`MAX_DEV_DUMP_CHUNK`]; `UnknownCriticalKey`.
    pub fn encode(&self) -> Result<Vec<u8>, BodyError> {
        self.check()?;
        encode_body(
            vec![
                (u(1), bytes(self.capture_id.as_bytes())),
                (u(2), u(self.offset)),
                (u(3), u(self.length)),
            ],
            &self.critical_keys,
            DEV_DUMP_FETCH_LAST,
        )
    }

    /// Decode a `dev.dumps.fetch` body.
    ///
    /// # Errors
    /// `Malformed`, `UnknownCriticalKey`, `Rule` (a missing key, a wrong type, a capture ID of the wrong size, a length
    /// outside 1..=[`MAX_DEV_DUMP_CHUNK`]).
    pub fn decode(bytes_in: &[u8]) -> Result<DevDumpFetch, BodyError> {
        const CP: &str = "key 1 capture_id is not a 16-byte capture ID";
        let v = decode_value(bytes_in)?;
        let b = body(&v, DEV_DUMP_FETCH_LAST, "the dump fetch body is not a map")?;
        let r = DevDumpFetch {
            capture_id: CaptureId::from_bytes(id16(b.need(1, "key 1 capture_id is missing")?, CP)?)
                .map_err(|_| BodyError::Rule(CP))?,
            offset: uint(
                b.need(2, "key 2 offset is missing")?,
                "key 2 offset is not a uint",
            )?,
            length: uint(
                b.need(3, "key 3 length is missing")?,
                "key 3 length is not a uint",
            )?,
            critical_keys: b.critical.clone(),
        };
        r.check()?;
        Ok(r)
    }
}

/// The `dev.dumps.fetch` 200 body: one chunk of the core file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevDumpChunk {
    /// Key 1: the request's offset.
    pub offset: u64,
    /// Key 2: at most [`MAX_DEV_DUMP_CHUNK`] bytes.
    pub data: Vec<u8>,
    /// Key 3: the core file's size when read.
    pub total: u64,
    /// Key 4: at offset 0 only, the core's SHA-256 the card's `tel.capture.created` record holds.
    pub sha256: Option<[u8; 32]>,
    /// Key 0.
    pub critical_keys: Vec<u64>,
}

impl DevDumpChunk {
    fn check(&self) -> Res<()> {
        if u64::try_from(self.data.len()).map_or(true, |n| n > MAX_DEV_DUMP_CHUNK) {
            return Err(BodyError::Rule("key 2 data is longer than 61440 bytes"));
        }
        if self.sha256.is_some() != (self.offset == 0) {
            return Err(BodyError::Rule(
                "key 4 sha256 is present exactly at offset 0",
            ));
        }
        Ok(())
    }

    /// Encode the body.
    ///
    /// # Errors
    /// `Rule` for too much data or a `sha256` present other than at offset 0; `UnknownCriticalKey`.
    pub fn encode(&self) -> Result<Vec<u8>, BodyError> {
        self.check()?;
        let mut m = vec![
            (u(1), u(self.offset)),
            (u(2), bytes(&self.data)),
            (u(3), u(self.total)),
        ];
        if let Some(h) = &self.sha256 {
            m.push((u(4), bytes(h)));
        }
        encode_body(m, &self.critical_keys, DEV_DUMP_CHUNK_LAST)
    }

    /// Decode a `dev.dumps.fetch` answer.
    ///
    /// # Errors
    /// `Malformed`, `UnknownCriticalKey`, `Rule` (a missing key, a wrong type, too much data, a digest of the wrong
    /// size, or a `sha256` present other than at offset 0).
    pub fn decode(bytes_in: &[u8]) -> Result<DevDumpChunk, BodyError> {
        let v = decode_value(bytes_in)?;
        let b = body(
            &v,
            DEV_DUMP_CHUNK_LAST,
            "the dump chunk answer is not a map",
        )?;
        let data = match b.need(2, "key 2 data is missing")? {
            DValue::Bytes(d) => d.clone(),
            _ => return Err(BodyError::Rule("key 2 data is not a byte string")),
        };
        let r = DevDumpChunk {
            offset: uint(
                b.need(1, "key 1 offset is missing")?,
                "key 1 offset is not a uint",
            )?,
            data,
            total: uint(
                b.need(3, "key 3 total is missing")?,
                "key 3 total is not a uint",
            )?,
            sha256: b
                .get(4)
                .map(|h| fixed::<32>(h, "key 4 sha256 is not 32 bytes"))
                .transpose()?,
            critical_keys: b.critical.clone(),
        };
        r.check()?;
        Ok(r)
    }
}

// ---- dev.bundles.capture (S2.13 PR-4, WP-D1-13)
//
// The request carries no body (the empty inline body). The 200 body: `{1: development_epoch uint >= 1, ? 2:
// loaded_core bstr(32), 3: core_generation uint, 4: platform, 5: installed [* installed], 6: faults [* fault]}`, with
// `platform = {? 1: card_slug, ? 2: part_number, ? 3: psid, ? 4: firmware, ? 5: bsp, ? 6: doca, 7: kernel,
// ? 8: execution_mode, 9: bom_digest bstr(32)}`, `installed = {1: instance, 2: artifact bstr(32), 3: generation uint,
// 4: state}` (at most [`MAX_DEV_BUNDLE_INSTALLED`], strictly ascending by instance) and `fault = {1: seq uint
// 1..=u32::MAX, 2: failpoint, 3: hits uint}` (at most [`MAX_DEV_BUNDLE_FAULTS`], strictly ascending by seq). Every text
// is [`valid_bundle_text`]. Key 2 is absent while the card does not know its loaded core. The card fields a generic host
// lacks (slug, part number, PSID, firmware, BSP, execution mode) and DOCA where none is installed are absent, never
// empty (XO ruling OQ4); an optional key is never `null`. The body is typed only: IDs, digests, counters, bounded ASCII
// versions and state words, never free-form card text (SEAM-18 CT-TEL-04). Nested maps follow owner ruling R-C1: an
// unsigned-integer key above the table is ignored, key 0 or a key that is not an unsigned integer is refused.

/// The most `installed` entries of a `dev.bundles.capture` answer.
pub const MAX_DEV_BUNDLE_INSTALLED: usize = 64;
/// The most `faults` entries of a `dev.bundles.capture` answer.
pub const MAX_DEV_BUNDLE_FAULTS: usize = 64;
/// The longest text of a `dev.bundles.capture` answer, in bytes.
pub const MAX_DEV_BUNDLE_TEXT: usize = 128;

/// A text of a `dev.bundles.capture` answer: 1-[`MAX_DEV_BUNDLE_TEXT`] bytes of printable ASCII (0x20-0x7e).
pub fn valid_bundle_text(s: &str) -> bool {
    (1..=MAX_DEV_BUNDLE_TEXT).contains(&s.len()) && s.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

/// Key 4 of a [`DevBundleContribution`]: the card's admitted platform facts and the BOM that admitted them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevBundlePlatform {
    /// Key 1: the BOM's card slug; absent on a generic host.
    pub card_slug: Option<String>,
    /// Key 2: absent on a generic host.
    pub part_number: Option<String>,
    /// Key 3: absent on a generic host.
    pub psid: Option<String>,
    /// Key 4: absent on a generic host.
    pub firmware: Option<String>,
    /// Key 5: absent on a generic host.
    pub bsp: Option<String>,
    /// Key 6: absent where no DOCA is installed.
    pub doca: Option<String>,
    /// Key 7.
    pub kernel: String,
    /// Key 8: absent on a generic host.
    pub execution_mode: Option<String>,
    /// Key 9: the admitting BOM's `bom_digest`.
    pub bom_digest: [u8; 32],
}

impl DevBundlePlatform {
    fn optional(&self) -> [(u64, &Option<String>); 7] {
        [
            (1, &self.card_slug),
            (2, &self.part_number),
            (3, &self.psid),
            (4, &self.firmware),
            (5, &self.bsp),
            (6, &self.doca),
            (8, &self.execution_mode),
        ]
    }

    fn texts_valid(&self) -> bool {
        valid_bundle_text(&self.kernel)
            && self
                .optional()
                .iter()
                .all(|(_, v)| v.as_deref().is_none_or(valid_bundle_text))
    }

    fn value(&self) -> DValue {
        let mut m: Vec<(DValue, DValue)> = self
            .optional()
            .iter()
            .filter_map(|(k, v)| v.as_ref().map(|s| (u(*k), DValue::Text(s.clone()))))
            .collect();
        m.push((u(7), DValue::Text(self.kernel.clone())));
        m.push((u(9), bytes(&self.bom_digest)));
        DValue::Map(m)
    }

    fn of(v: &DValue) -> Res<DevBundlePlatform> {
        let e = nested_map(v, "key 4 platform is not a map")?;
        let opt = |k: u64, what: &'static str| -> Res<Option<String>> {
            field(e, k)
                .map(|t| text(t, what).map(str::to_owned))
                .transpose()
        };
        Ok(DevBundlePlatform {
            card_slug: opt(1, "platform card_slug is not text")?,
            part_number: opt(2, "platform part_number is not text")?,
            psid: opt(3, "platform psid is not text")?,
            firmware: opt(4, "platform firmware is not text")?,
            bsp: opt(5, "platform bsp is not text")?,
            doca: opt(6, "platform doca is not text")?,
            kernel: text(
                need(e, 7, "platform has no kernel")?,
                "platform kernel is not text",
            )?
            .to_owned(),
            execution_mode: opt(8, "platform execution_mode is not text")?,
            bom_digest: fixed::<32>(
                need(e, 9, "platform has no bom_digest")?,
                "platform bom_digest is not 32 bytes",
            )?,
        })
    }
}

/// One hosted instance of a [`DevBundleContribution`]'s installed set: its deciding installation record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevBundleInstalled {
    /// Key 1: the hosted provider instance.
    pub instance: String,
    /// Key 2: the release's digest.
    pub artifact: ArtifactDigest,
    /// Key 3: the installation generation.
    pub generation: u64,
    /// Key 4: the record's state word (`active`, `failed`, ...).
    pub state: String,
}

/// One armed fault of the requesting development session in a [`DevBundleContribution`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevBundleFault {
    /// Key 1: the console's `D/faults` `seq`.
    pub seq: std::num::NonZeroU32,
    /// Key 2: the failpoint's name.
    pub failpoint: String,
    /// Key 3: hits so far.
    pub hits: u64,
}

/// The `dev.bundles.capture` 200 body: this card's typed contribution to a repro bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevBundleContribution {
    /// Key 1: the node's development epoch, the request's.
    pub development_epoch: NonZeroU64,
    /// Key 2: the loaded core's measured digest; `None` while it is unknown.
    pub loaded_core: Option<ArtifactDigest>,
    /// Key 3: the journal's `core_generation`.
    pub core_generation: u64,
    /// Key 4.
    pub platform: DevBundlePlatform,
    /// Key 5, strictly ascending by instance.
    pub installed: Vec<DevBundleInstalled>,
    /// Key 6, strictly ascending by seq.
    pub faults: Vec<DevBundleFault>,
    /// Key 0.
    pub critical_keys: Vec<u64>,
}

impl DevBundleContribution {
    fn check(&self) -> Res<()> {
        if self.installed.len() > MAX_DEV_BUNDLE_INSTALLED {
            return Err(BodyError::Rule("key 5 installed has too many entries"));
        }
        if self.faults.len() > MAX_DEV_BUNDLE_FAULTS {
            return Err(BodyError::Rule("key 6 faults has too many entries"));
        }
        if !self
            .installed
            .windows(2)
            .all(|w| matches!(w, [a, b] if a.instance < b.instance))
        {
            return Err(BodyError::Rule(
                "key 5 installed is not strictly ascending by instance",
            ));
        }
        if !self
            .faults
            .windows(2)
            .all(|w| matches!(w, [a, b] if a.seq < b.seq))
        {
            return Err(BodyError::Rule(
                "key 6 faults is not strictly ascending by seq",
            ));
        }
        let texts_valid = self.platform.texts_valid()
            && self
                .installed
                .iter()
                .all(|i| valid_bundle_text(&i.instance) && valid_bundle_text(&i.state))
            && self.faults.iter().all(|f| valid_bundle_text(&f.failpoint));
        if !texts_valid {
            return Err(BodyError::Rule(
                "a text is not 1-128 bytes of printable ASCII",
            ));
        }
        Ok(())
    }

    /// Encode the body.
    ///
    /// # Errors
    /// `Rule` for a list over its bound, out of order or repeated, or a text breaking [`valid_bundle_text`];
    /// `UnknownCriticalKey`.
    pub fn encode(&self) -> Result<Vec<u8>, BodyError> {
        self.check()?;
        let installed = |i: &DevBundleInstalled| {
            DValue::Map(vec![
                (u(1), DValue::Text(i.instance.clone())),
                (u(2), bytes(i.artifact.as_bytes())),
                (u(3), u(i.generation)),
                (u(4), DValue::Text(i.state.clone())),
            ])
        };
        let fault = |f: &DevBundleFault| {
            DValue::Map(vec![
                (u(1), u(u64::from(f.seq.get()))),
                (u(2), DValue::Text(f.failpoint.clone())),
                (u(3), u(f.hits)),
            ])
        };
        let mut m = vec![(u(1), u(self.development_epoch.get()))];
        if let Some(d) = &self.loaded_core {
            m.push((u(2), bytes(d.as_bytes())));
        }
        m.extend([
            (u(3), u(self.core_generation)),
            (u(4), self.platform.value()),
            (
                u(5),
                DValue::Array(self.installed.iter().map(installed).collect()),
            ),
            (u(6), DValue::Array(self.faults.iter().map(fault).collect())),
        ]);
        encode_body(m, &self.critical_keys, DEV_BUNDLE_CONTRIBUTION_LAST)
    }

    /// Decode a `dev.bundles.capture` answer.
    ///
    /// # Errors
    /// `Malformed`, `UnknownCriticalKey`, `UnknownKey` (key 0 or a key that is not an unsigned integer in a nested
    /// map), `Rule` (a missing key, a wrong type, an epoch or seq of 0, a seq above `u32::MAX`, a digest that is not 32
    /// bytes, a list or text breaking the encode rules).
    pub fn decode(bytes_in: &[u8]) -> Result<DevBundleContribution, BodyError> {
        let v = decode_value(bytes_in)?;
        let b = body(
            &v,
            DEV_BUNDLE_CONTRIBUTION_LAST,
            "the bundle contribution is not a map",
        )?;
        let installed = array(
            b.need(5, "key 5 installed is missing")?,
            "key 5 installed is not an array",
        )?
        .iter()
        .map(|x| {
            let e = nested_map(x, "an installed entry is not a map")?;
            Ok(DevBundleInstalled {
                instance: text(
                    need(e, 1, "an installed entry has no instance")?,
                    "an installed instance is not text",
                )?
                .to_owned(),
                artifact: ArtifactDigest(fixed::<32>(
                    need(e, 2, "an installed entry has no artifact")?,
                    "an installed artifact is not 32 bytes",
                )?),
                generation: uint(
                    need(e, 3, "an installed entry has no generation")?,
                    "an installed generation is not a uint",
                )?,
                state: text(
                    need(e, 4, "an installed entry has no state")?,
                    "an installed state is not text",
                )?
                .to_owned(),
            })
        })
        .collect::<Res<Vec<_>>>()?;
        let faults = array(
            b.need(6, "key 6 faults is missing")?,
            "key 6 faults is not an array",
        )?
        .iter()
        .map(|x| {
            const SEQ: &str = "a fault seq is not a uint in 1..=u32::MAX";
            let e = nested_map(x, "a fault is not a map")?;
            Ok(DevBundleFault {
                seq: std::num::NonZeroU32::new(u32_of(need(e, 1, "a fault has no seq")?, SEQ)?)
                    .ok_or(BodyError::Rule(SEQ))?,
                failpoint: text(
                    need(e, 2, "a fault has no failpoint")?,
                    "a fault failpoint is not text",
                )?
                .to_owned(),
                hits: uint(
                    need(e, 3, "a fault has no hits")?,
                    "a fault hits is not a uint",
                )?,
            })
        })
        .collect::<Res<Vec<_>>>()?;
        let r = DevBundleContribution {
            development_epoch: nonzero(
                b.need(1, "key 1 development_epoch is missing")?,
                "key 1 development_epoch is not a uint >= 1",
            )?,
            loaded_core: b
                .get(2)
                .map(|d| {
                    fixed::<32>(d, "key 2 loaded_core is not a 32-byte digest").map(ArtifactDigest)
                })
                .transpose()?,
            core_generation: uint(
                b.need(3, "key 3 core_generation is missing")?,
                "key 3 core_generation is not a uint",
            )?,
            platform: DevBundlePlatform::of(b.need(4, "key 4 platform is missing")?)?,
            installed,
            faults,
            critical_keys: b.critical.clone(),
        };
        r.check()?;
        Ok(r)
    }
}

// ---- dev.test_clock.set and dev.test_clock.get (SEAM-06 test-clock slice (c))
//
// The body (the set request, and both 200 answers): `{1: offset_ms int, 2: uncertainty_ms uint (u32), 3: steps [* {1:
// at_ms uint, 2: jump_ms int}]}`, an `int` being a CBOR major type 0 or 1 within i64. `at_ms` is milliseconds after
// the card's storage installs the script; `jump_ms` moves the reading from then on. The codec checks the shape only:
// the bounds (step count, order, zero jumps, uncertainty, range) are the card's, through the one script constructor.

/// A signed integer (major type 0 or 1).
fn int(n: i64) -> DValue {
    match u64::try_from(n) {
        Ok(p) => DValue::Uint(p),
        // -1 - m == n, so m == !n, which is >= 0 for a negative n
        Err(_) => DValue::Nint(u64::try_from(!n).unwrap_or(0)),
    }
}

/// A signed integer within i64.
fn sint(v: &DValue, what: &'static str) -> Res<i64> {
    match v {
        DValue::Uint(n) => i64::try_from(*n).map_err(|_| BodyError::Rule(what)),
        DValue::Nint(m) => i64::try_from(*m)
            .map(|m| !m)
            .map_err(|_| BodyError::Rule(what)),
        _ => Err(BodyError::Rule(what)),
    }
}

/// One step of a [`DevTestClock`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DevTestClockStep {
    /// Key 1: when the step takes effect, milliseconds after the script is installed.
    pub at_ms: u64,
    /// Key 2: the move, milliseconds (forward when positive, a rollback when negative).
    pub jump_ms: i64,
}

/// The `dev.test_clock.set` body and the `dev.test_clock.set|get` 200 body (see the section comment above).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevTestClock {
    /// Key 1: the reading's offset from the card's boottime before any step, milliseconds.
    pub offset_ms: i64,
    /// Key 2: the half-width of every reading, milliseconds.
    pub uncertainty_ms: u32,
    /// Key 3: the steps, as sent.
    pub steps: Vec<DevTestClockStep>,
    /// Key 0.
    pub critical_keys: Vec<u64>,
}

// ---- dev.profiles.start (S2.11 slice 3, WP-D1-11)
//
// The request: `{1: installation_id bstr(16), 2: seconds uint, 3: hz uint}`, seconds 1..=[`MAX_DEV_PROFILE_SECONDS`],
// hz 1..=[`MAX_DEV_PROFILE_HZ`]. Its 200 body: `{1: capture_id bstr(16), 2: size uint, 3: sha256 bstr(32), 4: seconds
// uint, 5: hz uint}`, the profile file's size and SHA-256 and the spec the card ran.

/// The most seconds of one `dev.profiles.start`.
pub const MAX_DEV_PROFILE_SECONDS: u64 = 5;
/// The highest `hz` of one `dev.profiles.start`.
pub const MAX_DEV_PROFILE_HZ: u64 = 999;

fn profile_spec_ok(seconds: u64, hz: u64) -> Res<()> {
    if !(1..=MAX_DEV_PROFILE_SECONDS).contains(&seconds) {
        return Err(BodyError::Rule("seconds is not 1..=5"));
    }
    if !(1..=MAX_DEV_PROFILE_HZ).contains(&hz) {
        return Err(BodyError::Rule("hz is not 1..=999"));
    }
    Ok(())
}

/// The `dev.profiles.start` request body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevProfileStart {
    /// Key 1: the installation whose provider process is profiled.
    pub installation_id: InstallationId,
    /// Key 2: 1..=[`MAX_DEV_PROFILE_SECONDS`].
    pub seconds: u64,
    /// Key 3: 1..=[`MAX_DEV_PROFILE_HZ`].
    pub hz: u64,
    /// Key 0.
    pub critical_keys: Vec<u64>,
}

impl DevTestClock {
    /// Encode the body.
    ///
    /// # Errors
    /// `UnknownCriticalKey`; `Malformed` for a body above the CBOR cap.
    pub fn encode(&self) -> Result<Vec<u8>, BodyError> {
        let step =
            |s: &DevTestClockStep| DValue::Map(vec![(u(1), u(s.at_ms)), (u(2), int(s.jump_ms))]);
        encode_body(
            vec![
                (u(1), int(self.offset_ms)),
                (u(2), u(u64::from(self.uncertainty_ms))),
                (u(3), DValue::Array(self.steps.iter().map(step).collect())),
            ],
            &self.critical_keys,
            DEV_TEST_CLOCK_LAST,
        )
    }

    /// Decode a `dev.test_clock.set` body or a `dev.test_clock.set|get` answer.
    ///
    /// # Errors
    /// `Malformed`, `UnknownCriticalKey`, `UnknownKey` (key 0 or a key that is not an unsigned integer in a step),
    /// `Rule` (a missing key, a wrong type, an integer outside its range).
    pub fn decode(bytes_in: &[u8]) -> Result<DevTestClock, BodyError> {
        let v = decode_value(bytes_in)?;
        let b = body(&v, DEV_TEST_CLOCK_LAST, "the test clock body is not a map")?;
        let steps = array(
            b.need(3, "key 3 steps is missing")?,
            "key 3 steps is not an array",
        )?
        .iter()
        .map(|s| {
            let e = nested_map(s, "a step is not a map")?;
            Ok(DevTestClockStep {
                at_ms: uint(
                    need(e, 1, "a step has no at_ms")?,
                    "a step at_ms is not a uint",
                )?,
                jump_ms: sint(
                    need(e, 2, "a step has no jump_ms")?,
                    "a step jump_ms is not an i64",
                )?,
            })
        })
        .collect::<Res<Vec<_>>>()?;
        Ok(DevTestClock {
            offset_ms: sint(
                b.need(1, "key 1 offset_ms is missing")?,
                "key 1 offset_ms is not an i64",
            )?,
            uncertainty_ms: u32_of(
                b.need(2, "key 2 uncertainty_ms is missing")?,
                "key 2 uncertainty_ms is not a u32",
            )?,
            steps,
            critical_keys: b.critical.clone(),
        })
    }
}

impl DevProfileStart {
    /// Encode the body.
    ///
    /// # Errors
    /// `Rule` for seconds or hz out of range; `UnknownCriticalKey`.
    pub fn encode(&self) -> Result<Vec<u8>, BodyError> {
        profile_spec_ok(self.seconds, self.hz)?;
        encode_body(
            vec![
                (u(1), bytes(self.installation_id.as_bytes())),
                (u(2), u(self.seconds)),
                (u(3), u(self.hz)),
            ],
            &self.critical_keys,
            DEV_PROFILE_START_LAST,
        )
    }

    /// Decode a `dev.profiles.start` body.
    ///
    /// # Errors
    /// `Malformed`, `UnknownCriticalKey`, `Rule` (a missing key, a wrong type, an ID of the wrong size, seconds or hz
    /// out of range).
    pub fn decode(bytes_in: &[u8]) -> Result<DevProfileStart, BodyError> {
        const IN: &str = "key 1 installation_id is not a 16-byte installation ID";
        let v = decode_value(bytes_in)?;
        let b = body(
            &v,
            DEV_PROFILE_START_LAST,
            "the profile start body is not a map",
        )?;
        let r = DevProfileStart {
            installation_id: InstallationId::from_bytes(id16(
                b.need(1, "key 1 installation_id is missing")?,
                IN,
            )?)
            .map_err(|_| BodyError::Rule(IN))?,
            seconds: uint(
                b.need(2, "key 2 seconds is missing")?,
                "key 2 seconds is not a uint",
            )?,
            hz: uint(b.need(3, "key 3 hz is missing")?, "key 3 hz is not a uint")?,
            critical_keys: b.critical.clone(),
        };
        profile_spec_ok(r.seconds, r.hz)?;
        Ok(r)
    }
}

/// The `dev.profiles.start` 200 body: the profile the card wrote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevProfileStarted {
    /// Key 1.
    pub capture_id: CaptureId,
    /// Key 2: the profile file's size in bytes.
    pub size: u64,
    /// Key 3: the profile file's SHA-256.
    pub sha256: [u8; 32],
    /// Key 4: the seconds the card sampled.
    pub seconds: u64,
    /// Key 5: the samples per second the card used.
    pub hz: u64,
    /// Key 0.
    pub critical_keys: Vec<u64>,
}

impl DevProfileStarted {
    /// Encode the body.
    ///
    /// # Errors
    /// `Rule` for seconds or hz out of range; `UnknownCriticalKey`.
    pub fn encode(&self) -> Result<Vec<u8>, BodyError> {
        profile_spec_ok(self.seconds, self.hz)?;
        encode_body(
            vec![
                (u(1), bytes(self.capture_id.as_bytes())),
                (u(2), u(self.size)),
                (u(3), bytes(&self.sha256)),
                (u(4), u(self.seconds)),
                (u(5), u(self.hz)),
            ],
            &self.critical_keys,
            DEV_PROFILE_STARTED_LAST,
        )
    }

    /// Decode a `dev.profiles.start` answer.
    ///
    /// # Errors
    /// `Malformed`, `UnknownCriticalKey`, `Rule` (a missing key, a wrong type, an ID or digest of the wrong size,
    /// seconds or hz out of range).
    pub fn decode(bytes_in: &[u8]) -> Result<DevProfileStarted, BodyError> {
        const CP: &str = "key 1 capture_id is not a 16-byte capture ID";
        let v = decode_value(bytes_in)?;
        let b = body(
            &v,
            DEV_PROFILE_STARTED_LAST,
            "the profile answer is not a map",
        )?;
        let r = DevProfileStarted {
            capture_id: CaptureId::from_bytes(id16(b.need(1, "key 1 capture_id is missing")?, CP)?)
                .map_err(|_| BodyError::Rule(CP))?,
            size: uint(
                b.need(2, "key 2 size is missing")?,
                "key 2 size is not a uint",
            )?,
            sha256: fixed::<32>(
                b.need(3, "key 3 sha256 is missing")?,
                "key 3 sha256 is not 32 bytes",
            )?,
            seconds: uint(
                b.need(4, "key 4 seconds is missing")?,
                "key 4 seconds is not a uint",
            )?,
            hz: uint(b.need(5, "key 5 hz is missing")?, "key 5 hz is not a uint")?,
            critical_keys: b.critical.clone(),
        };
        profile_spec_ok(r.seconds, r.hz)?;
        Ok(r)
    }
}
