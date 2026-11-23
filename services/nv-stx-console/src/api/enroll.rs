//! The device-authorization ceremony and the registry reads on `console.api` (SEAM-23 §3.4, §3.15.1, §3.22;
//! WP-D0-10 slice 2).
//!
//! - `POST /v1/system/device-authorizations` (no session): the card's create. The console checks the `MK` proof of
//!   possession over §3.4.2's request digest, recomputes the fingerprint, checks the expected console identity and
//!   accepts exactly g = `binding_floor` + 1 (or `CON_OWNER_CONFLICT`). It stores `Pending` for 15 minutes and answers
//!   the user code and the `device_code`, whose SHA-256 is all it keeps.
//! - `GET /v1/system/device-authorizations?user_code=…`, `GET …/{dz}` (console session): the administrator's view, never
//!   the `device_code`.
//! - `POST …/{dz}/approve` (console session; `console:devices.approve`, which `console.admin` holds, T3):
//!   `expected_fingerprint` must match, in any case, compared as bytes in constant time, and the required
//!   `expected_request_nonce_sha256` (64 lowercase hex characters, else 400 `ERR_MALFORMED_MESSAGE` with nothing
//!   counted) must be the SHA-256 of the card's stored `request_nonce`, also compared in constant time (nv-stx3's ruling,
//!   21 November 2026). Both compares always run; either failing is the same counted `CON_FINGERPRINT_MISMATCH` with its
//!   `con.enrollment.mismatch` record (three mismatches expire it); `delegated_actions` are 1..=8 §3.5.3 group names
//!   (else 400 `ERR_MALFORMED_MESSAGE`, as the device PATCH) and ⊆ `requested_actions`.
//! - `POST …/{dz}/deny` (the same console session; WP-D0-09 slice 3, PR 3a): `{reason}`, `Pending` → `Denied`
//!   (terminal); a denied authorization's redeem is 403 `CON_AUTHORIZATION_DENIED`.
//! - `POST …/{dz}/redeem` (no session): the `device_code` (constant-time digest compare; an unknown `dz` or a wrong
//!   code is the concealed 404) and the `MK` proof over §3.4.4's digest (`nv_stx_identity::cert::redeem_digest`, the
//!   card's own implementation) at a strictly increasing `poll_seq`. Pending, denied and expired answer their §3.4.4
//!   codes. The first approved redeem issues the card's management credential under the console's device-management
//!   CA ([`super::issuer`]; SEAM-13 §3.6 profile over the CSR's `MK` key) and consumes the authorization, creating the
//!   `RegisteredDevice` with the credential's chain in one durable batch; a repeat within 10 minutes re-delivers the
//!   same bytes from that stored chain (INV-CON-06), never a new credential. The 200 is the full §3.4.4 success body:
//!   the generations and `delegated_actions`, `credential_chain_der_b64` `[leaf, CA]`, `credential_not_after`,
//!   `desired_state_key_spki_b64`, `alg`, the absolute `channel_url` and `channel_params` (`{}` until the channel
//!   slice). It carries certificates and public keys only.
//! - `GET /v1/system/registered-devices`, `…/{node_id}` (console session): the registry.
//!
//! The claim kind (§3.4.3, S5.5 slice 2 (c)) comes from the create's `prior_binding`: absent, a `console_pairing` at the
//! card's reservation g; naming this console, a `reauthorization` of the binding it names, which must be the node's
//! record here (not a `removed` tombstone) at that `binding_generation`, else `CON_OWNER_CONFLICT`; naming another
//! console, a `transfer`, not served yet (`ERR_FEATURE_PLANNED`). A re-authorization under the registered `MK` (§3.6.3)
//! and one under another `MK` (the recovery row: `recovery: true`, a `key_epoch` strictly above the registered one, and
//! an approver holding `console:devices.recover`) redeem alike: the same binding ID and generation,
//! `credential_generation` + 1, every earlier generation revoked, the old credential's live session ended. Any case
//! the row does not allow is `CON_OWNER_CONFLICT`, as is a `console_pairing` under another `MK`.
//!
//! The create carries §3.4.2's PKCS#10 `csr_der_b64`, checked by `nv_stx_identity::cert::verify_enrollment_csr`
//! (SEAM-13 §3.6 `csr` row); `device_hint` and `agent` are bounded but not yet stored or shown. A pending poll inside the
//! interval is `CON_AUTHORIZATION_SLOW_DOWN` (+5 s each; the third expires it). Not yet: cancel, the lookup budget,
//! create idempotency by `request_id`, `If-Match` and
//! `Idempotency-Key` on approve and deny. Expiry and the credential's validity read the system clock (no SEAM-06
//! trusted time yet).
//!
//! The create's pre-authentication budgets (§3.4.6; S5.16, nv-stx3's lock-out ruling as SEAM-23 owner, 23 November
//! 2026). The route is served before authentication and a `node_id` is not secret before registration, so no budget is
//! keyed by `node_id` alone: each node-scoped one is keyed by (`node_id`, source key), the source key being the peer's
//! IPv4 /32 or IPv6 /64 (an IPv4-mapped IPv6 address counts as IPv4; [`super::source_key`]). Every refusal is 429
//! `CON_ENROLLMENT_BUDGET_EXHAUSTED`, writes nothing (but the one record below) and counts in
//! `nvstx_console_enrollment_budget_events_total{budget}`:
//! - per source key, any node: 10 admitted creates per minute and 60 per hour (a same-key resubmit counts);
//! - per source key, any node and key: at most 8 pending requests, not counting the ones the create supersedes (its own
//!   node and key), so a card's re-create is never refused by its own older request (metric `source_pending`);
//! - per (`node_id`, source key): 20 admitted creates per UTC day, and at most 3 pending requests under other keys. The
//!   fourth key's refusal writes `con.enrollment.key_conflict` (0x000B0024: the node, the refused key's SPKI SHA-256
//!   and the source key) with its window counter, at most once per (`node_id`, source key) per 10-minute window; the
//!   rest of the window is metric-only;
//! - per `node_id` across every source and key, at most 16 pending: a create every other budget admitted, for a node
//!   holding 16 under other keys, first cancels one in its own batch (metric `node_evicted`, no C1 record): the
//!   source holding the most, on a tie the one whose oldest request is oldest, and that source's oldest request.
//!
//! The console holds at most 1024 pending requests, a fair eviction bound and never a refusal (S5.16, nv-stx3's console
//! cap ruling, 23 November 2026): a create every budget admitted, with the pending requests its batch does not already
//! cancel (its supersede set, the per-node bound's victims) at 1024, first cancels victims in its own batch until there
//! is room (metric `console_evicted` per victim, no C1 record), chosen as the per-node bound chooses but across the
//! whole console. Approved requests are never evicted. The same-key supersede is unchanged.
//!
//! The store's terminal authorizations have a bounded retention (S5.16, nv-stx3's retention ruling M1, 23 November
//! 2026), so anonymous creates cannot grow it without bound: terminal means denied, expired, cancelled (superseded or
//! evicted) or pending past its expiry, never approved or redeemed and never a live pending request. An admitted
//! create prunes, in its own batch, every terminal record at least 24 hours past its expiry and, oldest first (by
//! expiry, then ID), as many more as keep the console at most 4096 terminal records after its batch, at most 64 per
//! create, so one create's work stays bounded and repeated creates converge to the ceiling. Each pruned record is one
//! `0xC01C` `authorization_pruned` record (replayed at open, so a restart holds the same set), with no C1 record (the
//! audit chain is never pruned) and one `tracing::info!` per create that prunes. A refused create prunes nothing. A
//! pruned `dz` answers every lookup (get, approve, deny, redeem) as an unknown one does. With at most 1024 pending
//! requests, the approved and redeemed ones (an administrator's or a grant's work) and 4096 terminal ones, the store's
//! authorizations stay bounded.
//!
//! The counters are `0xC01B` `budget_counter` records in the console store, written in the admitted create's batch
//! (fixed windows aligned to the Unix epoch), so they survive a restart and replicas share them (INV-CON-35).
//!
//! Residual (recorded in the rulings): an attacker who shares the card's source key (behind the same NAT, or in the
//! same IPv6 /64) shares its budgets, so it can fill the card's three other-key slots, and spend its day, source and
//! pending budgets; one with at least 15 other source keys, or sharing the card's, can make the per-node bound evict
//! the card's pending request; and a flooder with enough source keys (at least 128 at 8 pending each to fill the 1024,
//! fewer to win the per-node eviction) can make the console-wide bound cancel pending requests, though it never refuses
//! a create from another source, and each of its sources is held at 8 pending. The card's poll then answers 410
//! `CON_AUTHORIZATION_EXPIRED`, as for a superseded request, and a same-key re-create is admitted again (subject to its
//! source's budgets). The cancelled requests such a flood leaves are terminal and held only within the retention bound
//! above. Fixed windows admit up to twice a budget across a window boundary.
//!
//! C1 audit (nv-stx3's rulings, 9 November 2026): a create the pre-auth budget admitted, an approve, a deny, a first
//! redeem and a registered-device PATCH each write their `con.enrollment.requested` / `_approved` / `_denied` /
//! `_redeemed` or `con.device.updated` record (SEAM-17 audit codes 56-60) in the same batch as the state they record,
//! so an unknown outcome reconciles by request ID. The refusals that write state (nv-stx3's rulings, 9 November 2026):
//! approve's counted fingerprint mismatch writes `con.enrollment.mismatch` (0x000B0020); the transition to Expired
//! writes `con.enrollment.expired` (0x000B0021) by whichever route observes it (approve, deny, redeem), and a later
//! look at an authorization already Expired writes no state and no record; a redeem's re-delivery writes
//! `con.enrollment.redeemed` with `delivery` 2 (the first redeem 1). A pending or slow_down poll and a denied poll
//! write their poll bookkeeping only, with no C1 record (the poll metric the ruling asks for is owed: the console has no
//! metrics path).

use std::collections::BTreeMap;
use std::sync::Arc;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use nv_stx_auth::session::VerifiedSession;
use nv_stx_console_proto::action_groups::ActionGroup;
use nv_stx_errors::{ErrorCode, auz, con, err, id};
// the §3.4.4 redeem digest is identity's: the one implementation the card signs over
use nv_stx_identity::cert::{
    CREDENTIAL_SIG_ALG, enrollment_csr_spki, redeem_digest, verify_enrollment_csr,
};
use nv_stx_identity::node::NodeFingerprint;
use nv_stx_mgmt_api::meta::Rfc3339Millis;
use nv_stx_telemetry::audit::kinds::{
    CON_BINDING_ADMIN_REMOVED, CON_BINDING_REVOKED, CON_DEVICE_UPDATED, CON_ENROLLMENT_APPROVED,
    CON_ENROLLMENT_DENIED, CON_ENROLLMENT_EXPIRED, CON_ENROLLMENT_KEY_CONFLICT,
    CON_ENROLLMENT_MISMATCH, CON_ENROLLMENT_REDEEMED, CON_ENROLLMENT_REQUESTED,
};
use nv_stx_telemetry::audit::proto::audit_details::Details;
use nv_stx_telemetry::audit::proto::{
    ConDeviceUpdated, ConEnrollmentApproved, ConEnrollmentDenied, ConEnrollmentExpired,
    ConEnrollmentKeyConflict, ConEnrollmentMismatch, ConEnrollmentRedeemed, ConEnrollmentRequested,
};
use nv_stx_types::id::{ConsoleBindingId, ConsoleId, DeviceAuthorizationId, DeviceGroupId, NodeId};
use serde::{Deserialize, Serialize};

use super::channel::{ChannelView, Channels, Settled};
use super::{Answer, Console, actions, channel, entropy, grants};
use crate::metrics::{BudgetEvent, PollAnswer};
use crate::store::budget::BudgetKind;
use crate::store::{
    AuthState, AuthorizationPruning, DeviceAuthorization, Enrollment, EnrollmentGrant, GrantState,
    PendingDelegation, ROLE_PDK, Rec, RegisteredDevice, TxnError, role_name,
};

/// The ceremony's collection.
pub(crate) const DEVICE_AUTHORIZATIONS_PATH: &str = "/v1/system/device-authorizations";
/// The registry.
pub(crate) const REGISTERED_DEVICES_PATH: &str = "/v1/system/registered-devices";
/// The create body's schema.
pub(crate) const CREATE_SCHEMA: &str = "nv-stx.device-authorization-request.v1";
/// The proof algorithm the slice accepts.
pub(crate) const POP_ALG: &str = "ecdsa-p256-sha256";
/// §3.4.2: `expires_in` 900 s, `interval` 5 s.
const TTL_MS: u64 = 900_000;
const INTERVAL_S: u32 = 5;
/// §3.4.4: a repeat redeem with a valid proof re-delivers within 10 minutes of the consumption.
const REDELIVER_MS: u64 = 600_000;
/// §3.4.6 budgets (S5.16, nv-stx3's lock-out ruling, 23 November 2026): pending requests under other keys per
/// (`node_id`, source key), never per `node_id` alone; and pending per console, a fair eviction bound (S5.16 console
/// cap ruling), never a refusal.
const PENDING_PER_NODE_SOURCE: usize = 3;
const PENDING_PER_CONSOLE: usize = 1024;
/// Pending requests per source key, any node and key, not counting the ones a create supersedes (its own node and key):
/// a create over it is refused (S5.16 console cap ruling).
const PENDING_PER_SOURCE: usize = 8;
/// The per-node bound across every source and key: a create admitted by every other budget for a node already holding
/// this many pending requests evicts one first ([`eviction_victim`]), never refuses.
const PENDING_PER_NODE_TOTAL: usize = 16;
/// §3.4.6: admitted creates per source key, any node, per minute and per hour.
const CREATES_PER_SOURCE_MINUTE: u32 = 10;
const CREATES_PER_SOURCE_HOUR: u32 = 60;
/// §3.4.6: admitted creates per (`node_id`, source key) per UTC day.
const CREATES_PER_NODE_SOURCE_DAY: u32 = 20;
/// `con.enrollment.key_conflict` records per (`node_id`, source key) per 10-minute window: the rest are metric-only.
const KEY_CONFLICT_RECORDS_PER_WINDOW: u32 = 1;
/// The create's bounded retention of terminal authorizations (S5.16, nv-stx3's retention ruling M1, 23 November 2026):
/// a terminal record is pruned once this long past its expiry, ...
const TERMINAL_RETENTION_MS: u64 = 86_400_000;
/// ... the console keeps at most this many terminal records (the oldest go first) ...
const TERMINAL_CEILING: usize = 4096;
/// ... and one create prunes at most this many, so its cost stays bounded and repeated creates converge to the ceiling.
const PRUNE_PER_CREATE: usize = 64;
/// §3.4.6: three failed approvals expire the authorization.
const MAX_FAILED_APPROVALS: u32 = 3;
/// §3.4.6: the `slow_down` answer that expires the authorization.
const MAX_SLOW_DOWNS: u32 = 3;

/// Whether a redeem of `a` at `now` (Unix ms) comes before the interval: `INTERVAL_S` plus 5 s per `slow_down` so far,
/// from the previous redeem with a valid proof (never before the first).
fn too_soon(a: &DeviceAuthorization, now: u64) -> bool {
    let interval_s = INTERVAL_S.saturating_add(a.slow_downs.saturating_mul(5));
    a.last_poll_unix_ms != 0
        && now.saturating_sub(a.last_poll_unix_ms) < u64::from(interval_s).saturating_mul(1000)
}
/// §3.4.2: at most 16 requested action groups.
const MAX_ACTIONS: usize = 16;
/// The user-code alphabet (RFC 8628 §6.1 style, §3.4.2).
const USER_CODE_ALPHABET: &[u8; 20] = b"BCDFGHJKLMNPQRSTVWXZ";
/// The DER prefix of a P-256 SubjectPublicKeyInfo (id-ecPublicKey, prime256v1, BIT STRING of 66 bytes), followed by
/// the 65-byte uncompressed point. A constant comparison, not an ASN.1 parse.
pub(crate) const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

// ---- encodings ----

pub(crate) fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub(crate) fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Base64 (`url` alphabet or the standard one), with padding only for the standard alphabet.
pub(crate) fn b64(b: &[u8], url: bool) -> String {
    let a = if url { B64URL } else { B64 };
    let mut out = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for (i, shift) in [18u32, 12, 6, 0].into_iter().enumerate() {
            if i <= c.len() {
                out.push(char::from(a[((n >> shift) & 63) as usize]));
            } else if !url {
                out.push('=');
            }
        }
    }
    out
}

/// Decodes [`b64`]'s output (strict: canonical, no whitespace).
pub(crate) fn unb64(s: &str, url: bool) -> Option<Vec<u8>> {
    let a = if url { B64URL } else { B64 };
    let body = if url { s } else { s.trim_end_matches('=') };
    if !url && !s.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(body.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0u32;
    for ch in body.bytes() {
        let v = a.iter().position(|&x| x == ch)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    // the leftover bits must be zero, and a single leftover sextet is not a valid length
    (bits < 6 && acc & ((1 << bits) - 1) == 0 && b64(&out, url) == s).then_some(out)
}

pub(super) fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut m = Vec::new();
    for p in parts {
        m.extend_from_slice(p);
    }
    let d = digest(&SHA256, &m);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// An `MK` (P-256) signature over `msg`, given the key as a SubjectPublicKeyInfo (the redeem `pop`, and the channel's
/// renew `pop_sig`, S1.9 C2b).
pub(super) fn verify(spki: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Some(point) = spki.strip_prefix(&P256_SPKI_PREFIX[..]) else {
        return false;
    };
    point.len() == 65
        && UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
            .verify(msg, sig)
            .is_ok()
}

fn user_code() -> Option<String> {
    let rng = SystemRandom::new();
    let mut out = String::with_capacity(9);
    while out.len() < 9 {
        let mut b = [0u8; 1];
        rng.fill(&mut b).ok()?;
        // rejection sampling: 240 = 12 × 20, so every letter is equally likely
        if b[0] < 240 {
            if out.len() == 4 {
                out.push('-');
            }
            out.push(char::from(USER_CODE_ALPHABET[usize::from(b[0] % 20)]));
        }
    }
    Some(out)
}

/// Case and `-` normalised (§3.4.3).
fn normalise_user_code(s: &str) -> String {
    let c: String = s
        .chars()
        .filter(|c| *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if c.len() == 8 && c.is_ascii() {
        format!("{}-{}", &c[..4], &c[4..])
    } else {
        String::new()
    }
}

/// An action-group name: 1-64 bytes of `[a-z0-9._-]`.
pub(super) fn valid_action(a: &str) -> bool {
    (1..=64).contains(&a.len())
        && a.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

pub(super) fn now_ms() -> u64 {
    crate::now_unix().1
}

pub(super) fn json<T: Serialize>(status: u16, v: &T) -> Answer {
    serde_json::to_vec(v).map_or_else(
        |_| Answer::Problem(err::ERR_INTERNAL, None),
        |b| Answer::Json(status, b),
    )
}

pub(super) fn store_answer<E>(e: TxnError<E>, f: impl FnOnce(E) -> Answer) -> Answer {
    match e {
        TxnError::Refused(r) => f(r),
        TxnError::Store(nv_stx_auth::local::StoreError::OutcomeUnknown) => {
            Answer::Problem(err::ERR_OUTCOME_UNKNOWN, None)
        }
        TxnError::Store(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// One JSON object of type `T` (serde would also take the array form of a struct).
pub(super) fn parse<T: for<'de> Deserialize<'de>>(body: &[u8]) -> Option<T> {
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    if !v.is_object() {
        return None;
    }
    serde_json::from_value(v).ok()
}

// ---- wire records ----

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateRequest {
    pub(crate) schema: String,
    pub(crate) request_id: String,
    pub(crate) node_id: String,
    pub(crate) key_epoch: u64,
    pub(crate) csr_der_b64: String,
    pub(crate) request_nonce_b64: String,
    pub(crate) binding_floor: u64,
    pub(crate) fingerprint: String,
    pub(crate) expected_console_identity: String,
    pub(crate) requested_actions: Vec<String>,
    #[serde(default)]
    pub(crate) claim_ref: Option<String>,
    /// Display only, never an admission claim (§3.4.2); bounded here, not yet stored or shown.
    #[serde(default)]
    pub(crate) device_hint: Option<DeviceHint>,
    /// Display only (§3.4.2); bounded here, not yet stored or shown.
    #[serde(default)]
    pub(crate) agent: Option<AgentHint>,
    /// §3.4.2/§3.4.5: an unattended enrollment grant, the COSE_Sign1 bytes in standard base64 (at most 4 KiB). Used
    /// only to find the grant by digest; never stored or logged.
    #[serde(default)]
    pub(crate) enrollment_grant: Option<String>,
    /// §3.4.2 `prior_binding`: absent for a `console_pairing`; naming this console, a `reauthorization` of the binding
    /// it names (the console derives the claim kind from it, §3.4.3).
    #[serde(default)]
    pub(crate) prior_binding: Option<PriorBinding>,
    /// §3.4.3 "Registered to this console, different `MK`": the card asks for a recovery rotation. Absent = false.
    #[serde(default)]
    pub(crate) recovery: bool,
}

/// §3.4.2 `prior_binding`: `{console_id, console_identity, binding_generation}`, every field required.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PriorBinding {
    pub(crate) console_id: String,
    pub(crate) console_identity: String,
    pub(crate) binding_generation: u64,
}

/// §3.4.2 `device_hint`: `{psid, model, serial?}`, each at most 64 bytes.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeviceHint {
    pub(crate) psid: String,
    pub(crate) model: String,
    #[serde(default)]
    pub(crate) serial: Option<String>,
}

/// §3.4.2 `agent`: `{version, loaded_core_digest, mode, development_epoch}`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AgentHint {
    pub(crate) version: String,
    pub(crate) loaded_core_digest: String,
    pub(crate) mode: String,
    pub(crate) development_epoch: u64,
}

/// The display hints' bound: §3.4.2's 64 bytes per `device_hint` field, applied to `agent`'s strings as well (a
/// `sha256:` digest text is 71 bytes, so `loaded_core_digest` gets 128).
fn hints_bounded(d: Option<&DeviceHint>, a: Option<&AgentHint>) -> bool {
    let short = |s: &str| s.len() <= 64;
    d.is_none_or(|d| short(&d.psid) && short(&d.model) && d.serial.as_deref().is_none_or(short))
        && a.is_none_or(|a| {
            // a development_epoch is a SEAM-02 NonZeroU64 generation: 1 on a card never in development mode
            short(&a.version)
                && a.loaded_core_digest.len() <= 128
                && short(&a.mode)
                && a.development_epoch != 0
        })
}

#[derive(Debug, Serialize)]
struct CreateResponse {
    device_authorization_id: String,
    user_code: String,
    verification_uri: String,
    verification_uri_complete: String,
    expires_in: u32,
    interval: u32,
    device_code: String,
    console_id: String,
    console_identity: String,
    console_role: &'static str,
    binding_generation: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApproveRequest {
    expected_fingerprint: String,
    /// The SHA-256 of the card's 32-byte `request_nonce`, 64 lowercase hex characters, as the card's register answer
    /// shows it (SEAM-23 §3.4.3; nv-stx3's ruling of 21 November 2026). Required: absent or malformed is 400.
    expected_request_nonce_sha256: String,
    delegated_actions: Vec<String>,
    reason: String,
}

/// The approve's `expected_request_nonce_sha256`: exactly 64 lowercase hex characters, as its 32 bytes; `None` for
/// any other text (an uppercase digit, a sign, another length), which the approve refuses as malformed.
fn nonce_digest(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    unhex(text).and_then(|b| <[u8; 32]>::try_from(b).ok())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pop {
    alg: String,
    sig_b64: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RedeemRequest {
    device_code: String,
    poll_seq: u64,
    pop: Pop,
}

/// §3.4.3 deny.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DenyRequest {
    reason: String,
}

/// §3.4.4 `alg`: the algorithms actually used (INV-CON-48).
#[derive(Debug, Serialize)]
struct RedeemAlg {
    credential_sig: &'static str,
    desired_state_sig: &'static str,
}

/// §3.4.4 `channel_params` (§3.14.6 initial limits): an empty object until the channel slice.
#[derive(Debug, Serialize)]
struct ChannelParams {}

/// §3.4.4's success body.
#[derive(Debug, Serialize)]
struct RedeemResponse {
    console_id: String,
    console_identity: String,
    console_role: &'static str,
    binding_generation: u64,
    credential_generation: u64,
    delegation_revision: u64,
    delegated_actions: Vec<String>,
    /// `[leaf, device-management CA]`, standard base64 of each DER.
    credential_chain_der_b64: Vec<String>,
    credential_not_after: Rfc3339Millis,
    desired_state_key_spki_b64: String,
    alg: RedeemAlg,
    channel_url: String,
    channel_params: ChannelParams,
}

/// The administrator's view of an authorization: never the `device_code` or its digest.
#[derive(Debug, Serialize)]
struct AuthorizationView {
    device_authorization_id: String,
    node_id: String,
    fingerprint: String,
    state: AuthState,
    requested_actions: Vec<String>,
    delegated_actions: Vec<String>,
    binding_generation: u64,
    created_at: Option<Rfc3339Millis>,
    expires_at: Option<Rfc3339Millis>,
    /// A `reauthorization` of this console's binding (§3.4.3); left out for a `console_pairing`.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    reauthorization: bool,
    /// The card asked for a recovery rotation (§3.4.3); left out while false.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    recovery: bool,
    /// For a re-authorization under another `MK`: the registered key's `nvfp1:` fingerprint, shown beside the new one
    /// (`fingerprint`) so the administrator approves the change of key knowingly; left out otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    registered_fingerprint: Option<String>,
}

#[derive(Debug, Serialize)]
struct DeviceView {
    node_id: String,
    fingerprint: String,
    state: String,
    binding_generation: u64,
    credential_generation: u64,
    delegation_revision: u64,
    delegated_actions: Vec<String>,
    registered_at: Option<Rfc3339Millis>,
    /// SEAM-23 owner ruling R-C8: the channel's state from the in-memory session table.
    channel: ChannelView,
    /// §3.15.1 selection labels and groups (never authority), and the revision `If-Match` takes as `"r<revision>"`.
    labels: BTreeMap<String, String>,
    groups: Vec<String>,
    revision: u64,
    /// A delegation change sent to the card or waiting for it, whose answer is not stored (R-C3-2).
    #[serde(skip_serializing_if = "Option::is_none")]
    pending_delegation: Option<PendingDelegation>,
    /// The roles the card's last HELLO reported and whether it has a role-assignment source (WP-D3-29 t6b, RE-5):
    /// display and selection only, never authority (§3.7 DeviceObserved).
    roles: Vec<String>,
    role_assignment: bool,
    /// When those facts were last stored; absent while no HELLO reported one.
    #[serde(skip_serializing_if = "Option::is_none")]
    roles_as_of: Option<Rfc3339Millis>,
}

#[derive(Debug, Serialize)]
pub(super) struct Items<T> {
    pub(super) items: Vec<T>,
}

/// The administrator's view of `a`, read beside the registry `e` (for a re-authorization's registered fingerprint).
fn authorization_view(a: &DeviceAuthorization, e: &Enrollment) -> AuthorizationView {
    let registered_fingerprint = e
        .device(&a.node_id)
        .filter(|d| a.reauthorization && d.mk_spki_hex != a.mk_spki_hex)
        .map(|d| d.fingerprint.clone());
    AuthorizationView {
        reauthorization: a.reauthorization,
        recovery: a.recovery,
        registered_fingerprint,
        device_authorization_id: a.id.clone(),
        node_id: a.node_id.clone(),
        fingerprint: a.fingerprint.clone(),
        state: a.state,
        requested_actions: a.requested_actions.clone(),
        delegated_actions: a.delegated_actions.clone(),
        binding_generation: a.binding_generation,
        created_at: Rfc3339Millis::from_unix_millis(a.created_unix_ms),
        expires_at: Rfc3339Millis::from_unix_millis(a.expires_unix_ms),
    }
}

fn device_view(d: &RegisteredDevice, channels: &Channels) -> DeviceView {
    DeviceView {
        channel: channels.view(&d.node_id),
        node_id: d.node_id.clone(),
        fingerprint: d.fingerprint.clone(),
        state: d.state.clone(),
        binding_generation: d.binding_generation,
        credential_generation: d.credential_generation,
        delegation_revision: d.delegation_revision,
        delegated_actions: d.delegated_actions.clone(),
        registered_at: Rfc3339Millis::from_unix_millis(d.registered_unix_ms),
        labels: d.labels.clone(),
        groups: d.groups.clone(),
        revision: d.revision(),
        pending_delegation: d.pending_delegation.clone(),
        roles: d.observed_roles.clone(),
        role_assignment: d.role_assignment,
        roles_as_of: d
            .roles_as_of_unix_ms
            .and_then(Rfc3339Millis::from_unix_millis),
    }
}

impl Console {
    fn console_identity(&self) -> String {
        // the SAN cards pin, the host of their console_url (§3.1)
        self.name.identity.clone()
    }

    /// The §3.4.4 success body of `d`, from its stored credential, so a re-delivery is byte-identical (INV-CON-06);
    /// `None` for a record with no stored credential.
    fn redeem_body(&self, d: &RegisteredDevice) -> Option<RedeemResponse> {
        if d.credential_chain_der_hex.is_empty() {
            return None;
        }
        let chain = d
            .credential_chain_der_hex
            .iter()
            .map(|c| unhex(c).map(|der| b64(&der, false)))
            .collect::<Option<Vec<_>>>()?;
        Some(RedeemResponse {
            console_id: self.store.identity().console_id.to_text(),
            console_identity: self.console_identity(),
            console_role: role_name(self.store.identity().role),
            binding_generation: d.binding_generation,
            credential_generation: d.credential_generation,
            delegation_revision: d.delegation_revision,
            delegated_actions: d.delegated_actions.clone(),
            credential_chain_der_b64: chain,
            credential_not_after: Rfc3339Millis::from_unix_millis(
                d.credential_not_after_unix_s.checked_mul(1000)?,
            )?,
            desired_state_key_spki_b64: b64(self.issuer.desired_state_spki(), false),
            // both are ECDSA P-256 SHA-256 keys of this console's store
            alg: RedeemAlg {
                credential_sig: CREDENTIAL_SIG_ALG,
                desired_state_sig: CREDENTIAL_SIG_ALG,
            },
            // §3.4.4: an absolute URL on this console's origin
            channel_url: format!(
                "{}{REGISTERED_DEVICES_PATH}/{}/channel",
                self.name.origin, d.node_id
            ),
            channel_params: ChannelParams {},
        })
    }
}

/// The ID bytes of authorization `a` and of its card (stored text that no longer parses is an internal fault).
fn ids_of(a: &DeviceAuthorization) -> Result<([u8; 16], [u8; 16]), ErrorCode> {
    let dz = DeviceAuthorizationId::parse_text(&a.id).map_err(|_| err::ERR_INTERNAL)?;
    let node = NodeId::parse_text(&a.node_id).map_err(|_| err::ERR_INTERNAL)?;
    Ok((*dz.as_bytes(), *node.as_bytes()))
}

/// The draft of an enrollment or device kind `kind` (audit code `action`) about card `node` by `who`: target the card
/// (its node scope, `registered_device`; nv-stx3's rulings, 9 November 2026), details `details` (IDs and codes only).
fn device_draft(
    kind: u32,
    action: u32,
    who: super::audit::Who,
    node: [u8; 16],
    binding: Option<[u8; 16]>,
    details: Details,
) -> super::audit::Draft {
    super::audit::Draft {
        kind,
        action,
        who,
        what: super::audit::What::Device { node, binding },
        refused: None,
        details: Some(details),
    }
}

/// The SEAM-23 §3.5.3 codes of the action-group names in `names`, ascending and without repeats (a name that is not
/// a group has no code and is left out).
fn group_codes(names: &[String]) -> Vec<u8> {
    let mut codes: Vec<u8> = names
        .iter()
        .filter_map(|n| ActionGroup::from_name(n))
        .map(ActionGroup::code)
        .collect();
    codes.sort_unstable();
    codes.dedup();
    codes
}

/// How many distinct names in `names` are not SEAM-23 §3.5.3 group names: the `unrecognized_count` of
/// `con.enrollment.approved` (nv-stx3's ruling, 9 November 2026, case (a)). Such a name grants nothing: the card refuses
/// a redeem body that carries one (`nv-stx-agent` `console_contact.rs`, `ActionGroup::from_name` or
/// `CON_ACTION_NOT_DELEGATED`), and every console check asks [`RegisteredDevice::delegates`] for a group's own name.
/// Since nv-stx3's ruling "A + P1" (10 November 2026) approve refuses such a name before any write, so a new approval
/// records 0; the field stays for the records already stored.
fn unrecognized_count(names: &[String]) -> u32 {
    let mut unknown: Vec<&str> = names
        .iter()
        .filter(|n| ActionGroup::from_name(n).is_none())
        .map(String::as_str)
        .collect();
    unknown.sort_unstable();
    unknown.dedup();
    u32::try_from(unknown.len()).unwrap_or(u32::MAX)
}

/// `con.enrollment.redeemed`'s `delivery` (nv-stx3's ruling, 9 November 2026): the first redeem (the consumption) ...
const DELIVERY_FIRST: u32 = 1;
/// ... and a repeat redeem with a valid proof that re-delivers the stored credential (INV-CON-06).
const DELIVERY_REDELIVERY: u32 = 2;

/// The `con.enrollment.redeemed` draft (audit code 59) of `a`'s redeem registering `d`, `delivery` 1 or 2: actor
/// anonymous, as at create; the binding ID is the one `d` holds, unknown until the card's HELLO names it.
fn redeemed_draft(
    a: &DeviceAuthorization,
    d: &RegisteredDevice,
    delivery: u32,
) -> Result<super::audit::Draft, ErrorCode> {
    let binding = d
        .binding_id
        .as_deref()
        .map(ConsoleBindingId::parse_text)
        .transpose()
        .map_err(|_| err::ERR_INTERNAL)?
        .map(|b| *b.as_bytes());
    let (dz_b, node_b) = ids_of(a)?;
    Ok(device_draft(
        CON_ENROLLMENT_REDEEMED,
        super::audit::ACTION_DEVICE_AUTHORIZATIONS_REDEEM,
        super::audit::Who::Anonymous,
        node_b,
        binding,
        Details::ConEnrollmentRedeemed(ConEnrollmentRedeemed {
            authorization_id: dz_b.to_vec(),
            node_id: node_b.to_vec(),
            binding_id: binding.map(|b| b.to_vec()).unwrap_or_default(),
            delivery,
        }),
    ))
}

/// `con.enrollment.expired`'s `observed_by`: the route that saw the transition (nv-stx3's ruling, 9 November 2026).
const OBSERVED_BY_APPROVE: u32 = 1;
const OBSERVED_BY_DENY: u32 = 2;
const OBSERVED_BY_REDEEM: u32 = 3;

/// The `con.enrollment.expired` draft of `a`'s transition to Expired, as observed by route `observed_by` (its audit
/// code: 57 approve, 58 deny, 59 redeem) for `who`; outcome denied `CON_AUTHORIZATION_EXPIRED`. Only the caller that
/// writes the transition (a stored state other than Expired becoming Expired) builds it.
fn expired_draft(
    a: &DeviceAuthorization,
    observed_by: u32,
    who: super::audit::Who,
) -> Result<super::audit::Draft, ErrorCode> {
    let action = match observed_by {
        OBSERVED_BY_APPROVE => super::audit::ACTION_DEVICE_AUTHORIZATIONS_APPROVE,
        OBSERVED_BY_DENY => super::audit::ACTION_DEVICE_AUTHORIZATIONS_DENY,
        _ => super::audit::ACTION_DEVICE_AUTHORIZATIONS_REDEEM,
    };
    let (dz_b, node_b) = ids_of(a)?;
    Ok(super::audit::Draft {
        refused: Some(con::CON_AUTHORIZATION_EXPIRED),
        ..device_draft(
            CON_ENROLLMENT_EXPIRED,
            action,
            who,
            node_b,
            None,
            Details::ConEnrollmentExpired(ConEnrollmentExpired {
                authorization_id: dz_b.to_vec(),
                node_id: node_b.to_vec(),
                observed_by,
            }),
        )
    })
}

/// The records of `a` turning Expired as route `observed_by` saw it: the Expired authorization and its
/// `con.enrollment.expired` record, in the caller's batch. `None` when `a` is already stored Expired: a later look
/// writes no state and no record (nv-stx3's ruling, 9 November 2026).
fn expire(
    e: &Enrollment,
    console_id: [u8; 16],
    now: u64,
    a: &DeviceAuthorization,
    observed_by: u32,
    who: super::audit::Who,
) -> Result<Option<Vec<Rec>>, ErrorCode> {
    if a.state == AuthState::Expired {
        return Ok(None);
    }
    let record = super::audit::record(e, console_id, now, &expired_draft(a, observed_by, who)?)?;
    let expired = DeviceAuthorization {
        state: AuthState::Expired,
        ..a.clone()
    };
    Ok(Some(vec![Rec::Authorization(expired), record]))
}

/// A pending or approved authorization past its TTL reads as expired.
fn live_state(a: &DeviceAuthorization, now: u64) -> AuthState {
    match a.state {
        AuthState::Pending | AuthState::Approved if now >= a.expires_unix_ms => AuthState::Expired,
        s => s,
    }
}

// ---- routes ----

/// The clock of the create's §3.4.6 budget windows (Unix ms): the system clock, or a test's.
fn budget_now(console: &Console) -> u64 {
    let _ = console;
    #[cfg(test)]
    {
        let t = console
            .budget_clock_ms
            .load(std::sync::atomic::Ordering::Relaxed);
        if t != 0 {
            return t;
        }
    }
    now_ms()
}

/// The console-wide pending bound: [`PENDING_PER_CONSOLE`], or a test's smaller one (0 reads the constant).
fn pending_per_console(console: &Console) -> usize {
    let _ = console;
    #[cfg(test)]
    {
        let n = console
            .pending_per_console_cap
            .load(std::sync::atomic::Ordering::Relaxed);
        if n != 0 {
            return n;
        }
    }
    PENDING_PER_CONSOLE
}

/// The retention's terminal ceiling and per-create prune bound: [`TERMINAL_CEILING`] and [`PRUNE_PER_CREATE`], or a
/// test's smaller ones (0 reads the constant).
fn retention_bounds(console: &Console) -> (usize, usize) {
    let _ = console;
    #[cfg(test)]
    {
        let ceiling = console
            .terminal_ceiling_cap
            .load(std::sync::atomic::Ordering::Relaxed);
        let cap = console
            .prune_per_create_cap
            .load(std::sync::atomic::Ordering::Relaxed);
        if ceiling != 0 || cap != 0 {
            let or = |n: usize, d: usize| if n == 0 { d } else { n };
            return (or(ceiling, TERMINAL_CEILING), or(cap, PRUNE_PER_CREATE));
        }
    }
    (TERMINAL_CEILING, PRUNE_PER_CREATE)
}

/// The clock the retention TTL's age reads (Unix ms): the system clock, or a test's.
fn retention_now(console: &Console, now: u64) -> u64 {
    let _ = console;
    #[cfg(test)]
    {
        let t = console
            .retention_clock_ms
            .load(std::sync::atomic::Ordering::Relaxed);
        if t != 0 {
            return t;
        }
    }
    now
}

/// Whether `a` is terminal at `now` for the retention: denied, expired, cancelled (superseded or evicted), or pending
/// past its expiry (it reads expired, [`live_state`]). Never an approved or a redeemed one (an approved one past its
/// expiry included: it is not pruned until a route has written it expired).
fn terminal(a: &DeviceAuthorization, now: u64) -> bool {
    match a.state {
        AuthState::Denied | AuthState::Expired | AuthState::Cancelled => true,
        AuthState::Pending => now >= a.expires_unix_ms,
        AuthState::Approved | AuthState::Redeemed => false,
    }
}

/// The terminal authorizations a create prunes (S5.16 retention), oldest first by (`expires_unix_ms`, ID): every one
/// at least [`TERMINAL_RETENTION_MS`] past its expiry at `aged_at`, and as many more as keep the terminal records at
/// most `ceiling` after the batch, whose own `incoming` cancellations count; at most `cap` of them.
fn prune_victims(
    e: &Enrollment,
    now: u64,
    aged_at: u64,
    incoming: usize,
    ceiling: usize,
    cap: usize,
) -> Vec<&DeviceAuthorization> {
    let mut held: Vec<&DeviceAuthorization> = e
        .authorizations
        .iter()
        .filter(|a| terminal(a, now))
        .collect();
    held.sort_by(|x, y| {
        (x.expires_unix_ms, x.id.as_str()).cmp(&(y.expires_unix_ms, y.id.as_str()))
    });
    // the records past the TTL are a prefix of that order
    let aged = held
        .iter()
        .take_while(|a| aged_at >= a.expires_unix_ms.saturating_add(TERMINAL_RETENTION_MS))
        .count();
    let over = held.len().saturating_add(incoming).saturating_sub(ceiling);
    held.truncate(aged.max(over).min(cap));
    held
}

/// The eviction victim among `held` (pending requests that stay pending: one node's for the per-node bound, every one
/// for the console-wide bound): the source key holding the most of them, on a tie the one whose oldest request is
/// oldest; within it, its oldest request. The requests written before source keys were stored count together as one
/// unknown source. Ages compare by creation time, then ID.
fn eviction_victim<'a>(held: &[&'a DeviceAuthorization]) -> Option<&'a DeviceAuthorization> {
    let age = |a: &DeviceAuthorization| (a.created_unix_ms, a.id.clone());
    let mut by_source: BTreeMap<Option<&str>, Vec<&'a DeviceAuthorization>> = BTreeMap::new();
    for a in held {
        by_source
            .entry(a.source_key_hex.as_deref())
            .or_default()
            .push(a);
    }
    by_source
        .into_values()
        .filter_map(|v| {
            let oldest = v.iter().copied().min_by_key(|a| age(a))?;
            Some((v.len(), oldest))
        })
        // most held first; on a tie the older oldest request (a smaller age is the greater candidate)
        .max_by(|(n1, o1), (n2, o2)| n1.cmp(n2).then_with(|| age(o2).cmp(&age(o1))))
        .map(|(_, oldest)| oldest)
}

/// A create refusal that writes nothing: its code and the budget event it counts, if one.
type NoState = (ErrorCode, Option<BudgetEvent>);

/// `POST /v1/system/device-authorizations` from the peer whose source key (`[4, IPv4]` or `[6, the IPv6 /64]`,
/// [`super::source_key`]) is `source`.
pub(crate) async fn create(body: &[u8], source: &[u8], console: &Arc<Console>) -> Answer {
    let malformed = || Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    let Some(req) = parse::<CreateRequest>(body) else {
        return malformed();
    };
    if req.schema != CREATE_SCHEMA {
        return Answer::Problem(con::CON_SCHEMA_UNSUPPORTED, None);
    }
    let (Ok(node), Some(csr), Some(nonce)) = (
        NodeId::parse_text(&req.node_id),
        unb64(&req.csr_der_b64, false),
        unb64(&req.request_nonce_b64, false).and_then(|n| <[u8; 32]>::try_from(n).ok()),
    ) else {
        return malformed();
    };
    if req.request_id.is_empty()
        || req.requested_actions.len() > MAX_ACTIONS
        || !req.requested_actions.iter().all(|a| valid_action(a))
        || !hints_bounded(req.device_hint.as_ref(), req.agent.as_ref())
    {
        return malformed();
    }
    let _ = &req.claim_ref;
    // §3.4.5: the grant is found by the digest of the bytes this console signed, so a match is a grant it minted
    let grant_digest = match req.enrollment_grant.as_deref() {
        None => None,
        Some(g) if g.len() > grants::MAX_GRANT_B64 => return malformed(),
        Some(g) => match unb64(g, false) {
            Some(bytes) if !bytes.is_empty() => Some(hex(&sha256(&[&bytes]))),
            _ => return malformed(),
        },
    };
    // ID_KEY_POSSESSION_FAILED (§3.4.2; SEAM-13 §3.6 `csr` row): the PKCS#10 is signed by the key it carries, its SAN
    // is this node, and its digest extension covers the nonce and the floor. That key is MK only through the
    // fingerprint below, which the administrator compares out of band at approve.
    let Some(spki) = enrollment_csr_spki(&csr).map(<[u8]>::to_vec) else {
        return Answer::Problem(id::ID_KEY_POSSESSION_FAILED, None);
    };
    if verify_enrollment_csr(&csr, &node, &nonce, req.binding_floor, &spki).is_err() {
        return Answer::Problem(id::ID_KEY_POSSESSION_FAILED, None);
    }
    let Ok(fp) = NodeFingerprint::compute(node.as_bytes(), &spki) else {
        return Answer::Problem(id::ID_KEY_POSSESSION_FAILED, None);
    };
    let fingerprint = fp.display();
    if fingerprint != req.fingerprint {
        return Answer::Problem(con::CON_FINGERPRINT_MISMATCH, None);
    }
    if req.expected_console_identity != console.console_identity() {
        return Answer::Problem(con::CON_WRONG_CONSOLE, None);
    }
    // §3.4.3: the claim kind comes from prior_binding. Absent: a console_pairing at the card's reservation g; naming
    // this console: a reauthorization at the binding generation it names, which must be the record's (checked against
    // the record in the transaction); naming another console: a transfer, which this console does not serve yet
    let reauthorization = match &req.prior_binding {
        None => None,
        Some(p) => {
            let Ok(named) = ConsoleId::parse_text(&p.console_id) else {
                return malformed();
            };
            if named != console.store.identity().console_id {
                tracing::warn!(
                    f.node_id = %node.to_text(),
                    f.refusal = "transfer_planned",
                    "console: a create naming another console's binding (a transfer) is not served yet"
                );
                return Answer::Problem(err::ERR_FEATURE_PLANNED, None);
            }
            // this console's ID with another identity is an inconsistent prior_binding (§3.4.2)
            if p.console_identity != console.console_identity() {
                return Answer::Problem(con::CON_OWNER_CONFLICT, None);
            }
            Some(p.binding_generation)
        }
    };
    // a recovery is a re-authorization's (§3.4.3, §3.6.4): with a console_pairing it changes nothing here, and a
    // registration under another MK stays refused at approve and redeem (registered_under_another_mk)
    let g = match reauthorization {
        // §3.4.2: a re-authorization reserves nothing and reads no generation from binding_floor
        Some(prior) => prior,
        // §3.4.2: a binding_floor of u64::MAX has no g
        None => match req.binding_floor.checked_add(1) {
            Some(g) => g,
            None => return Answer::Problem(con::CON_OWNER_CONFLICT, None),
        },
    };
    let (Ok(dz), Some(code), Some(device_code)) = (
        DeviceAuthorizationId::generate(&mut entropy()),
        user_code(),
        {
            let mut b = [0u8; 32];
            SystemRandom::new().fill(&mut b).ok().map(|()| b)
        },
    ) else {
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    let now = now_ms();
    let at = budget_now(console);
    let console_cap = pending_per_console(console);
    let (terminal_ceiling, prune_cap) = retention_bounds(console);
    let aged_at = retention_now(console, now);
    let source_hex = hex(source);
    let rec = DeviceAuthorization {
        id: dz.to_text(),
        node_id: node.to_text(),
        mk_spki_hex: hex(&spki),
        request_nonce_hex: hex(&nonce),
        binding_generation: g,
        fingerprint,
        requested_actions: req.requested_actions,
        user_code: code.clone(),
        device_code_sha256_hex: hex(&sha256(&[&device_code])),
        created_unix_ms: now,
        expires_unix_ms: now.saturating_add(TTL_MS),
        state: AuthState::Pending,
        delegated_actions: Vec::new(),
        approved_by: None,
        failed_approvals: 0,
        last_poll_seq: 0,
        last_poll_unix_ms: 0,
        slow_downs: 0,
        redeemed_unix_ms: None,
        reauthorization: reauthorization.is_some(),
        recovery: req.recovery,
        key_epoch: req.key_epoch,
        approved_as_recovery: false,
        source_key_hex: Some(source_hex.clone()),
    };
    // con.enrollment.key_conflict (S5.16): the refusal of a fourth key from this source for this node, anonymous, the
    // card the target; the node, the refused key's SPKI SHA-256 and the source key, never the key or a secret
    let conflict = super::audit::Draft {
        kind: CON_ENROLLMENT_KEY_CONFLICT,
        action: super::audit::ACTION_DEVICE_AUTHORIZATIONS_CREATE,
        who: super::audit::Who::Anonymous,
        what: super::audit::What::Device {
            node: *node.as_bytes(),
            binding: None,
        },
        refused: Some(con::CON_ENROLLMENT_BUDGET_EXHAUSTED),
        details: Some(Details::ConEnrollmentKeyConflict(
            ConEnrollmentKeyConflict {
                node_id: node.as_bytes().to_vec(),
                key_spki_sha256: sha256(&[&spki]).to_vec(),
                source_key: source.to_vec(),
            },
        )),
    };
    // con.enrollment.requested (audit code 56): actor anonymous (the card is not authenticated to the console here),
    // target the card; IDs and the key fingerprint only, never the user code or the device_code
    let requested = super::audit::Draft {
        kind: CON_ENROLLMENT_REQUESTED,
        action: super::audit::ACTION_DEVICE_AUTHORIZATIONS_CREATE,
        who: super::audit::Who::Anonymous,
        what: super::audit::What::Device {
            node: *node.as_bytes(),
            binding: None,
        },
        refused: None,
        details: Some(Details::ConEnrollmentRequested(ConEnrollmentRequested {
            authorization_id: dz.as_bytes().to_vec(),
            node_id: node.as_bytes().to_vec(),
            key_fingerprint: fp.as_bytes().to_vec(),
        })),
    };
    let c = Arc::clone(console);
    let done = super::audit::blocking(move || {
        c.store.transact(|e: &Enrollment| {
            let no_state = |code: ErrorCode| -> NoState { (code, None) };
            if rec.reauthorization {
                // §3.4.3: the record must be this binding, and another MK needs the recovery row (the approver's
                // console:devices.recover is approve's)
                reauthorize(e.device(&rec.node_id), &rec).map_err(no_state)?;
            } else if e
                .device(&rec.node_id)
                .is_some_and(|d| d.binding_generation >= g)
            {
                // §3.4.2: the console never picks a generation; its own record at or above g is a conflict
                return Err(no_state(con::CON_OWNER_CONFLICT));
            }
            // §3.4.6 (S5.16): the per-source budgets (any node) and the per (node_id, source) day budget count admitted
            // creates, a same-key resubmit included; over one, 429 and nothing written
            let node_source = format!("{}/{source_hex}", rec.node_id);
            for (kind, key, cap, event) in [
                (
                    BudgetKind::SourceMinute,
                    source_hex.as_str(),
                    CREATES_PER_SOURCE_MINUTE,
                    BudgetEvent::SourceMinute,
                ),
                (
                    BudgetKind::SourceHour,
                    source_hex.as_str(),
                    CREATES_PER_SOURCE_HOUR,
                    BudgetEvent::SourceHour,
                ),
                (
                    BudgetKind::NodeSourceDay,
                    node_source.as_str(),
                    CREATES_PER_NODE_SOURCE_DAY,
                    BudgetEvent::NodeSourceDay,
                ),
            ] {
                if e.budget_count(kind, key, at) >= cap {
                    return Err((con::CON_ENROLLMENT_BUDGET_EXHAUSTED, Some(event)));
                }
            }
            let pending: Vec<&DeviceAuthorization> = e
                .authorizations
                .iter()
                .filter(|a| live_state(a, now) == AuthState::Pending)
                .collect();
            // §3.4.6: a new request from the same node key supersedes its older ones
            let superseded = |a: &DeviceAuthorization| {
                a.node_id == rec.node_id && a.mk_spki_hex == rec.mk_spki_hex
            };
            // the per-source pending cap (S5.16 console cap ruling): pending requests from this source, any node and
            // key, but the ones this create supersedes, so a card's re-create is never refused by its own older
            // request; over it, 429 and nothing written. A request without a source key is never this source's
            let from_source = pending
                .iter()
                .filter(|a| {
                    a.source_key_hex.as_deref() == Some(source_hex.as_str()) && !superseded(a)
                })
                .count();
            if from_source >= PENDING_PER_SOURCE {
                return Err((
                    con::CON_ENROLLMENT_BUDGET_EXHAUSTED,
                    Some(BudgetEvent::SourcePending),
                ));
            }
            // §3.4.6: pending requests under other keys from this source for this node (S5.16: never from every
            // source, so no other source's keys can refuse the real card's create). A refusal writes one
            // con.enrollment.key_conflict record per (node_id, source) per 10-minute window, with its window counter,
            // and nothing else; the rest of the window's refusals are metric-only, so anonymous traffic cannot grow
            // the C1 chain without bound
            let other_keys_here = pending
                .iter()
                .filter(|a| {
                    a.node_id == rec.node_id
                        && a.mk_spki_hex != rec.mk_spki_hex
                        && a.source_key_hex == rec.source_key_hex
                })
                .count();
            if other_keys_here >= PENDING_PER_NODE_SOURCE {
                if e.budget_count(BudgetKind::KeyConflictAudit, &node_source, at)
                    >= KEY_CONFLICT_RECORDS_PER_WINDOW
                {
                    return Err((
                        con::CON_ENROLLMENT_BUDGET_EXHAUSTED,
                        Some(BudgetEvent::NodeSourceKeys),
                    ));
                }
                let mut written = vec![Rec::Budget(e.budget_bump(
                    BudgetKind::KeyConflictAudit,
                    &node_source,
                    at,
                ))];
                written.extend(
                    super::audit::records(e, c.store.console_id_bytes(), now, &[conflict])
                        .map_err(no_state)?,
                );
                return Ok((written, Err(con::CON_ENROLLMENT_BUDGET_EXHAUSTED)));
            }
            // the supersede set first, in this batch
            let mut recs: Vec<Rec> = pending
                .iter()
                .filter(|a| superseded(a))
                .map(|a| {
                    Rec::Authorization(DeviceAuthorization {
                        state: AuthState::Cancelled,
                        ..(*a).clone()
                    })
                })
                .collect();
            // the per-node bound (S5.16): with the node's other-key requests at 16, the fairest victim is cancelled in
            // this batch to make room (never a refusal); counted in the metric, no C1 record
            let mut held: Vec<&DeviceAuthorization> = pending
                .iter()
                .copied()
                .filter(|a| a.node_id == rec.node_id && a.mk_spki_hex != rec.mk_spki_hex)
                .collect();
            let mut cancelled: Vec<&str> = pending
                .iter()
                .filter(|a| superseded(a))
                .map(|a| a.id.as_str())
                .collect();
            let mut node_evicted = 0u32;
            while held.len() >= PENDING_PER_NODE_TOTAL {
                let Some(victim) = eviction_victim(&held) else {
                    break;
                };
                held.retain(|a| a.id != victim.id);
                cancelled.push(victim.id.as_str());
                recs.push(Rec::Authorization(DeviceAuthorization {
                    state: AuthState::Cancelled,
                    ..victim.clone()
                }));
                node_evicted = node_evicted.saturating_add(1);
            }
            // the console-wide bound (S5.16 console cap ruling): a fair eviction, never a refusal. Over the pending
            // requests this batch does not already cancel, while they hold the cap, the console-wide fairest victim
            // is cancelled in this batch (the same choice as the per-node bound's); counted in the metric, no C1
            // record. Approved requests are not pending, so never evicted
            let mut remaining: Vec<&DeviceAuthorization> = pending
                .iter()
                .copied()
                .filter(|a| !cancelled.contains(&a.id.as_str()))
                .collect();
            let mut console_evicted = 0u32;
            while remaining.len() >= console_cap {
                let Some(victim) = eviction_victim(&remaining) else {
                    break;
                };
                remaining.retain(|a| a.id != victim.id);
                recs.push(Rec::Authorization(DeviceAuthorization {
                    state: AuthState::Cancelled,
                    ..victim.clone()
                }));
                console_evicted = console_evicted.saturating_add(1);
            }
            // the bounded retention (S5.16 retention ruling M1): terminal records past the TTL, and the oldest over the
            // ceiling (this batch's cancellations counted), are pruned in this batch, at most prune_cap of them. They
            // are terminal before the batch, so none is one this batch cancels; no C1 record (the chain is not pruned)
            let incoming = cancelled
                .len()
                .saturating_add(usize::try_from(console_evicted).unwrap_or(usize::MAX));
            let pruned = prune_victims(e, now, aged_at, incoming, terminal_ceiling, prune_cap);
            let pruned_count = u32::try_from(pruned.len()).unwrap_or(u32::MAX);
            recs.extend(pruned.into_iter().map(|a| {
                Rec::AuthorizationPruned(AuthorizationPruning {
                    authorization: a.id.clone(),
                    pruned_at_unix_ms: now,
                })
            }));
            // the admitted create's counters, in its batch
            for (kind, key) in [
                (BudgetKind::SourceMinute, source_hex.as_str()),
                (BudgetKind::SourceHour, source_hex.as_str()),
                (BudgetKind::NodeSourceDay, node_source.as_str()),
            ] {
                recs.push(Rec::Budget(e.budget_bump(kind, key, at)));
            }
            // admitted by the pre-auth budget (INV-CON-35): only now is the request a C1 event, in this batch; a budget
            // refusal above (but the window's first key conflict) stays a metric, so anonymous traffic cannot grow the
            // chain
            let mut drafts = vec![requested];
            match grant_digest.as_deref() {
                None => recs.push(Rec::Authorization(rec)),
                Some(digest) => {
                    let (r, d) = apply_grant(e, digest, rec, now, c.store.identity().role)
                        .map_err(no_state)?;
                    recs.extend(r);
                    drafts.push(d);
                }
            }
            recs.extend(
                super::audit::records(e, c.store.console_id_bytes(), now, &drafts)
                    .map_err(no_state)?,
            );
            Ok((recs, Ok((node_evicted, console_evicted, pruned_count))))
        })
    })
    .await;
    let budget = &console.enrollment_budget;
    let refused = |code: ErrorCode, event: Option<BudgetEvent>| {
        if let Some(ev) = event {
            budget.count(ev);
            tracing::warn!(
                f.node_id = %node.to_text(),
                f.budget = ev.label(),
                "console: device authorization create refused by a pre-authentication budget"
            );
        }
        Answer::Problem(code, None)
    };
    match done {
        Ok(Ok(Ok((node_evicted, console_evicted, pruned)))) => {
            if pruned > 0 {
                tracing::info!(
                    f.node_id = %node.to_text(),
                    f.pruned = pruned,
                    "console: the create pruned terminal device authorizations (bounded retention)"
                );
            }
            for _ in 0..node_evicted {
                budget.count(BudgetEvent::NodeEvicted);
            }
            if node_evicted > 0 {
                tracing::warn!(
                    f.node_id = %node.to_text(),
                    f.evicted = node_evicted,
                    "console: the per-node bound evicted a pending device authorization"
                );
            }
            for _ in 0..console_evicted {
                budget.count(BudgetEvent::ConsoleEvicted);
            }
            if console_evicted > 0 {
                tracing::warn!(
                    f.node_id = %node.to_text(),
                    f.evicted = console_evicted,
                    "console: the console-wide pending bound evicted a pending device authorization"
                );
            }
        }
        // the window's first key conflict, recorded
        Ok(Ok(Err(code))) => return refused(code, Some(BudgetEvent::NodeSourceKeys)),
        Ok(Err(TxnError::Refused((code, event)))) => return refused(code, event),
        Ok(Err(e)) => return store_answer(e, |(code, _)| Answer::Problem(code, None)),
        Err(_) => return Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
    tracing::info!(
        f.device_authorization_id = %dz.to_text(),
        f.node_id = %node.to_text(),
        "console: device authorization created (pending)"
    );
    // §3.4.2: an absolute URL on this console's origin
    let uri = format!("{}{DEVICE_AUTHORIZATIONS_PATH}", console.name.origin);
    json(
        201,
        &CreateResponse {
            device_authorization_id: dz.to_text(),
            verification_uri_complete: format!("{uri}?user_code={code}"),
            verification_uri: uri,
            user_code: code,
            expires_in: (TTL_MS / 1000) as u32,
            interval: INTERVAL_S,
            device_code: b64(&device_code, true),
            console_id: console.store.identity().console_id.to_text(),
            console_identity: console.console_identity(),
            console_role: role_name(console.store.identity().role),
            binding_generation: g,
        },
    )
}

/// §3.4.5: the records a create carrying the grant of digest `digest` adds for `rec`. A usable grant (active, before
/// `not_after`, naming `rec`'s fingerprint, sharing at least one action with the request, and no registration of the
/// node under another MK) approves `rec` with the grant's actions ∩ the requested ones (in request order) and is
/// consumed by it, in this batch. Anything else leaves `rec` pending for a human. Either way one audit record names
/// what happened; none carries the grant bytes.
///
/// The C1 record's actor is anonymous (the card is not authenticated to the console at create), its target the grant
/// in the card's node scope; a refusal carries the nearest registered CON code: an unknown grant
/// `CON_AUTHORIZATION_DENIED`, consumed `CON_AUTHORIZATION_CONSUMED`, revoked `CON_CREDENTIAL_REVOKED`, expired
/// `CON_AUTHORIZATION_EXPIRED`, a fingerprint it does not allow `CON_FINGERPRINT_MISMATCH`, no common action
/// `CON_ACTION_NOT_DELEGATED`, another MK's registration `CON_OWNER_CONFLICT`. The console's `role` caps the actions:
/// a production console's grant never delegates `dev` (none left is `CON_ACTION_NOT_DELEGATED`).
///
/// The audit record is returned as its draft, so the create chains it after its own `con.enrollment.requested` record
/// in the same batch.
fn apply_grant(
    e: &Enrollment,
    digest: &str,
    rec: DeviceAuthorization,
    now: u64,
    role: u8,
) -> Result<(Vec<Rec>, super::audit::Draft), ErrorCode> {
    let node = rec.node_id.clone();
    let audit = |kind, grant: Option<&str>, refused| {
        grants::draft(
            kind,
            super::audit::Who::Anonymous,
            grant,
            Some(&node),
            refused,
        )
    };
    let Some(g) = e.grant_by_digest(digest) else {
        let a = audit(
            grants::AUDIT_MISMATCH,
            None,
            Some(con::CON_AUTHORIZATION_DENIED),
        )?;
        return Ok((vec![Rec::Authorization(rec)], a));
    };
    // the role ceiling holds for an unattended approval too: a production console's grant never delegates `dev`
    let delegated: Vec<String> = rec
        .requested_actions
        .iter()
        .filter(|r| g.delegated_actions.contains(r))
        .filter(|r| role_delegates(role, std::slice::from_ref(*r)))
        .cloned()
        .collect();
    let refusal = match g.state {
        GrantState::Consumed => Some(con::CON_AUTHORIZATION_CONSUMED),
        GrantState::Revoked => Some(con::CON_CREDENTIAL_REVOKED),
        GrantState::Active if now >= g.not_after_unix_ms => Some(con::CON_AUTHORIZATION_EXPIRED),
        GrantState::Active if !g.allowed_fingerprints.contains(&rec.fingerprint) => {
            Some(con::CON_FINGERPRINT_MISMATCH)
        }
        GrantState::Active if delegated.is_empty() => Some(con::CON_ACTION_NOT_DELEGATED),
        // a grant enrols a new binding (§3.4.5); a re-authorization, recovery or not, waits for an administrator
        GrantState::Active if rec.reauthorization || registered_under_another_mk(e, &rec) => {
            Some(con::CON_OWNER_CONFLICT)
        }
        GrantState::Active => None,
    };
    if let Some(code) = refusal {
        let a = audit(grants::AUDIT_MISMATCH, Some(&g.id), Some(code))?;
        return Ok((vec![Rec::Authorization(rec)], a));
    }
    let consumed = EnrollmentGrant {
        state: GrantState::Consumed,
        consumed_by: Some(rec.id.clone()),
        ..g.clone()
    };
    let a = audit(grants::AUDIT_CONSUMED, Some(&g.id), None)?;
    let approved = DeviceAuthorization {
        state: AuthState::Approved,
        delegated_actions: delegated,
        approved_by: Some(g.issued_by.clone()),
        ..rec
    };
    Ok((vec![Rec::Authorization(approved), Rec::Grant(consumed)], a))
}

/// `GET /v1/system/device-authorizations` with exactly one filter (SEAM-23 §11 `S/device-authorizations`, "GET list
/// (filters `user_code`, `state`)"; nv-stx3's ruling, 7 November 2026):
/// - `?user_code=…` (§3.4.3): at most one pending item;
/// - `?state=pending`: every pending authorization, oldest first, the cards waiting for approval (at most
///   `PENDING_PER_CONSOLE` by the §3.4.6 budget). An expired one is not pending (§3.4.7).
///
/// Both filters, neither, a repeated or unknown key, or another `state` is `ERR_MALFORMED_MESSAGE`. No item carries
/// the `device_code`, its digest or the user code.
pub(crate) fn list(query: &str, console: &Console) -> Answer {
    let (mut code, mut state) = (None, None);
    for kv in query.split('&') {
        match kv.split_once('=') {
            Some(("user_code", v)) if code.is_none() => code = Some(normalise_user_code(v)),
            Some(("state", v)) if state.is_none() => state = Some(v),
            _ => return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None),
        }
    }
    let one = match (code, state) {
        (Some(c), None) => Some(c),
        (None, Some("pending")) => None,
        _ => return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None),
    };
    let now = now_ms();
    match console.store.read(|e| {
        let pending = e
            .authorizations
            .iter()
            .filter(|a| live_state(a, now) == AuthState::Pending);
        match &one {
            Some(c) => pending
                .filter(|a| !c.is_empty() && a.user_code == *c)
                .take(1)
                .map(|a| authorization_view(a, e))
                .collect::<Vec<_>>(),
            None => {
                let mut v: Vec<_> = pending.collect();
                v.sort_by_key(|a| a.created_unix_ms);
                v.into_iter().map(|a| authorization_view(a, e)).collect()
            }
        }
    }) {
        Ok(items) => json(200, &Items { items }),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `GET /v1/system/device-authorizations/{dz}`.
pub(crate) fn get(dz: &str, console: &Console) -> Answer {
    let now = now_ms();
    match console.store.read(|e| {
        e.authorization(dz).map(|a| {
            let mut v = authorization_view(a, e);
            v.state = live_state(a, now);
            v
        })
    }) {
        Ok(Some(v)) => json(200, &v),
        Ok(None) => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// Which §3.4.3 row a re-authorization takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reauthorization {
    /// "Registered to this console, active | same `MK`" (§3.6.3): a new credential for the registered key.
    SameKey,
    /// "Registered to this console | different `MK`": a recovery rotation (§3.6.4); approve also needs
    /// `console:devices.recover`.
    Recovery,
}

/// The SEAM-23 §3.4.3 ownership check of the re-authorization `a` against the node's record `d`, at create, approve and
/// redeem alike: the record must exist, not be a `removed` tombstone, and be the binding `a` names (its
/// `binding_generation`); else `CON_OWNER_CONFLICT`, permanently. Under the registered `MK` it is a plain
/// re-authorization. Under another `MK` it is the recovery row: `recovery: true` and a `key_epoch` strictly greater than
/// the registered one (a record that holds none, 0, is never recovered: fail closed), else `CON_OWNER_CONFLICT`, as for
/// every case the row does not allow.
fn reauthorize(
    d: Option<&RegisteredDevice>,
    a: &DeviceAuthorization,
) -> Result<Reauthorization, ErrorCode> {
    let refuse = |why: &'static str| {
        tracing::warn!(
            f.device_authorization_id = %a.id,
            f.node_id = %a.node_id,
            f.refusal = why,
            "console: re-authorization refused (CON_OWNER_CONFLICT)"
        );
        Err(con::CON_OWNER_CONFLICT)
    };
    let Some(d) = d.filter(|d| d.state != channel::REMOVED) else {
        return refuse("no_binding_here");
    };
    if d.binding_generation != a.binding_generation {
        return refuse("other_binding_generation");
    }
    if d.mk_spki_hex == a.mk_spki_hex {
        return Ok(Reauthorization::SameKey);
    }
    if !a.recovery {
        return refuse("recovery_required");
    }
    if d.key_epoch == 0 || a.key_epoch <= d.key_epoch {
        return refuse("key_epoch_not_greater");
    }
    Ok(Reauthorization::Recovery)
}

/// The SEAM-23 §3.4.3 "Registered, different `MK`" row for a `console_pairing`: a node this console already registered
/// under another `MK` re-enrols only by a recovery re-authorization ([`reauthorize`]), so approve and redeem refuse a
/// pairing with `CON_OWNER_CONFLICT` and one approval of a pairing never replaces a registered node's key.
fn registered_under_another_mk(e: &Enrollment, a: &DeviceAuthorization) -> bool {
    let other = e
        .device(&a.node_id)
        .is_some_and(|d| d.mk_spki_hex != a.mk_spki_hex);
    if other {
        tracing::warn!(
            f.device_authorization_id = %a.id,
            f.node_id = %a.node_id,
            f.refusal = "recovery_required",
            "console: a registered node's re-enrolment under another MK needs the recovery path"
        );
    }
    other
}

/// The administrator's `expected_fingerprint` text as a fingerprint (nv-stx3's ruling "A + P1", 10 November 2026): the
/// SEAM-13 display form, its `nvfp1:` prefix in any case lower-cased before [`NodeFingerprint::parse_display`], which
/// takes the Crockford characters in either case. Text that does not decode is `None`: a mismatch.
fn admin_fingerprint(text: &str) -> Option<NodeFingerprint> {
    let prefix = nv_stx_identity::node::DISPLAY_PREFIX;
    let head = text.get(..prefix.len())?;
    let rest = text.get(prefix.len()..)?;
    if !head.eq_ignore_ascii_case(prefix) {
        return None;
    }
    NodeFingerprint::parse_display(&format!("{prefix}{rest}")).ok()
}

/// `POST /v1/system/device-authorizations/{dz}/approve`.
pub(crate) async fn approve(
    dz: &str,
    body: &[u8],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    let Some(req) = parse::<ApproveRequest>(body) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    if req.reason.len() > 256 || !req.delegated_actions.iter().all(|a| valid_action(a)) {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    }
    // nv-stx3's ruling (21 November 2026): a digest that is not 64 lowercase hex characters is malformed, refused
    // before the transaction: nothing counted, nothing written
    let Some(expected_nonce) = nonce_digest(&req.expected_request_nonce_sha256) else {
        tracing::warn!(
            f.device_authorization_id = %dz,
            f.refusal = "request_nonce_digest_malformed",
            "console: approve refused an expected_request_nonce_sha256 that is not 64 lowercase hex characters"
        );
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    // nv-stx3's ruling "A + P1" (10 November 2026): a delegated name that is not a SEAM-23 §3.5.3 group name is refused
    // as the device PATCH refuses it ([`approval`], `ERR_MALFORMED_MESSAGE`), before the transaction: no state, no record
    let Some(delegated) = approval(&req.delegated_actions) else {
        tracing::warn!(
            f.device_authorization_id = %dz,
            f.refusal = "delegated_action_not_a_group",
            "console: approve refused a delegated set that is not 1..=8 action-group names"
        );
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    // D329a-R4: a production console's ceiling excludes dev; refused before anything is read or written
    if let Err(code) =
        super::role::refuse_dev_on_production(console, delegated.iter().map(String::as_str))
    {
        return Answer::Problem(code, None);
    }
    let (c, dz, by, now) = (
        Arc::clone(console),
        dz.to_owned(),
        session.principal_id.to_text(),
        now_ms(),
    );
    let who = super::audit::admin(session);
    // §3.4.3: whether the approver holds console:devices.recover, read from the store now as the route gate reads the
    // role (before the transaction, which holds the store); `None` when it cannot be read. Asked only of a recovery
    let may_recover = console
        .store
        .admin_role(session.principal_id)
        .ok()
        .map(|r| r.is_some_and(|r| actions::holds(r, actions::RECOVER)));
    let done = super::audit::blocking(move || {
        c.store.transact(|e: &Enrollment| {
            let Some(a) = e.authorization(&dz) else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            match live_state(a, now) {
                AuthState::Pending => {}
                // the transition writes the Expired state with its con.enrollment.expired record; one already stored
                // Expired writes nothing
                AuthState::Expired => {
                    return match expire(
                        e,
                        c.store.console_id_bytes(),
                        now,
                        a,
                        OBSERVED_BY_APPROVE,
                        who,
                    )? {
                        Some(recs) => Ok((recs, Err(con::CON_AUTHORIZATION_EXPIRED))),
                        None => Err(con::CON_AUTHORIZATION_EXPIRED),
                    };
                }
                AuthState::Denied => return Err(con::CON_AUTHORIZATION_DENIED),
                AuthState::Redeemed => return Err(con::CON_AUTHORIZATION_CONSUMED),
                AuthState::Approved | AuthState::Cancelled => {
                    return Err(con::CON_OWNER_CONFLICT);
                }
            }
            let mut approved_as_recovery = false;
            if a.reauthorization {
                // §3.4.3, the record as it is now; a recovery also needs the approver's console:devices.recover, else
                // CON_OWNER_CONFLICT as for every case the row does not allow, nothing written
                if reauthorize(e.device(&a.node_id), a)? == Reauthorization::Recovery {
                    approved_as_recovery = true;
                    match may_recover {
                        Some(true) => {}
                        Some(false) => {
                            tracing::warn!(
                                f.device_authorization_id = %a.id,
                                f.node_id = %a.node_id,
                                f.refusal = "devices_recover_not_held",
                                "console: re-authorization refused (CON_OWNER_CONFLICT)"
                            );
                            return Err(con::CON_OWNER_CONFLICT);
                        }
                        None => return Err(auz::AUZ_DEPENDENCY_UNAVAILABLE),
                    }
                }
            } else if registered_under_another_mk(e, a) {
                return Err(con::CON_OWNER_CONFLICT);
            }
            // the card's fingerprint (stored as the display form the console computed) and the administrator's, each
            // as its 32 bytes, compared in constant time (nv-stx3's ruling "A + P1")
            let presented =
                NodeFingerprint::parse_display(&a.fingerprint).map_err(|_| err::ERR_INTERNAL)?;
            let admin = admin_fingerprint(&req.expected_fingerprint);
            let fingerprint_matches = admin.as_ref().is_some_and(|f| {
                verify_slices_are_equal(f.as_bytes(), presented.as_bytes()).is_ok()
            });
            // §3.4.3 (nv-stx3's ruling, 21 November 2026): the SHA-256 of the card's stored request nonce against the
            // administrator's digest, also in constant time. Both compares run, and `&` (no short circuit) folds them,
            // so the answer never says which one failed
            let stored_nonce = unhex(&a.request_nonce_hex)
                .and_then(|n| <[u8; 32]>::try_from(n).ok())
                .ok_or(err::ERR_INTERNAL)?;
            let nonce_matches =
                verify_slices_are_equal(&sha256(&[&stored_nonce]), &expected_nonce).is_ok();
            let matches = fingerprint_matches & nonce_matches;
            if !matches {
                // §3.4.6: the third mismatch expires it; each mismatch (the fingerprint's, the request nonce
                // digest's or both, alike) is counted durably, with its con.enrollment.mismatch record (fingerprints
                // only: the administrator's, empty when the text is not one, and the card's), and the third also with
                // the expiry's record
                let failed = a.failed_approvals.saturating_add(1);
                let next = DeviceAuthorization {
                    failed_approvals: failed,
                    state: if failed >= MAX_FAILED_APPROVALS {
                        AuthState::Expired
                    } else {
                        AuthState::Pending
                    },
                    ..a.clone()
                };
                let (dz_b, node_b) = ids_of(a)?;
                let expected = admin.map(|f| f.as_bytes().to_vec()).unwrap_or_default();
                let mut drafts = vec![super::audit::Draft {
                    refused: Some(con::CON_FINGERPRINT_MISMATCH),
                    ..device_draft(
                        CON_ENROLLMENT_MISMATCH,
                        super::audit::ACTION_DEVICE_AUTHORIZATIONS_APPROVE,
                        who,
                        node_b,
                        None,
                        Details::ConEnrollmentMismatch(ConEnrollmentMismatch {
                            authorization_id: dz_b.to_vec(),
                            node_id: node_b.to_vec(),
                            expected_fingerprint: expected,
                            presented_fingerprint: presented.as_bytes().to_vec(),
                        }),
                    )
                }];
                if next.state == AuthState::Expired {
                    drafts.push(expired_draft(a, OBSERVED_BY_APPROVE, who)?);
                }
                let mut recs = vec![Rec::Authorization(next)];
                recs.extend(super::audit::records(
                    e,
                    c.store.console_id_bytes(),
                    now,
                    &drafts,
                )?);
                return Ok((recs, Err(con::CON_FINGERPRINT_MISMATCH)));
            }
            if !within_requested(&delegated, &a.requested_actions)
                || !role_delegates(c.store.identity().role, &delegated)
            {
                return Err(con::CON_ACTION_NOT_DELEGATED);
            }
            let approved = DeviceAuthorization {
                state: AuthState::Approved,
                delegated_actions: delegated.clone(),
                approved_by: Some(by.clone()),
                approved_as_recovery,
                ..a.clone()
            };
            let view = authorization_view(&approved, e);
            let (dz_b, node_b) = ids_of(a)?;
            let record = super::audit::record(
                e,
                c.store.console_id_bytes(),
                now,
                &device_draft(
                    CON_ENROLLMENT_APPROVED,
                    super::audit::ACTION_DEVICE_AUTHORIZATIONS_APPROVE,
                    who,
                    node_b,
                    None,
                    Details::ConEnrollmentApproved(ConEnrollmentApproved {
                        authorization_id: dz_b.to_vec(),
                        node_id: node_b.to_vec(),
                        action_groups: group_codes(&approved.delegated_actions),
                        unrecognized_count: unrecognized_count(&approved.delegated_actions),
                    }),
                ),
            )?;
            Ok((vec![Rec::Authorization(approved), record], Ok(view)))
        })
    })
    .await;
    match done {
        Ok(Ok(Ok(view))) => {
            tracing::info!(
                f.device_authorization_id = %view.device_authorization_id,
                f.principal_id = %session.principal_id.to_text(),
                "console: device authorization approved"
            );
            json(200, &view)
        }
        Ok(Ok(Err(code))) => Answer::Problem(code, None),
        Ok(Err(e)) => store_answer(e, |code: ErrorCode| Answer::Problem(code, None)),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `POST /v1/system/device-authorizations/{dz}/deny` (§3.4.3; the console session approve takes): `Pending` →
/// `Denied`, terminal, after which the card's redeem answers 403 `CON_AUTHORIZATION_DENIED`. The `reason` is bounded,
/// not stored.
pub(crate) async fn deny(
    dz: &str,
    body: &[u8],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    let Some(req) = parse::<DenyRequest>(body) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    if req.reason.len() > 256 {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    }
    let (c, dz, now) = (Arc::clone(console), dz.to_owned(), now_ms());
    let who = super::audit::admin(session);
    let done = super::audit::blocking(move || {
        c.store.transact(|e: &Enrollment| {
            let Some(a) = e.authorization(&dz) else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            // §3.4.7: only Pending -> Denied
            match live_state(a, now) {
                AuthState::Pending => {}
                // as at approve: the transition with its record, an authorization already Expired nothing
                AuthState::Expired => {
                    return match expire(
                        e,
                        c.store.console_id_bytes(),
                        now,
                        a,
                        OBSERVED_BY_DENY,
                        who,
                    )? {
                        Some(recs) => Ok((recs, Err(con::CON_AUTHORIZATION_EXPIRED))),
                        None => Err(con::CON_AUTHORIZATION_EXPIRED),
                    };
                }
                AuthState::Denied => return Err(con::CON_AUTHORIZATION_DENIED),
                AuthState::Redeemed => return Err(con::CON_AUTHORIZATION_CONSUMED),
                AuthState::Approved | AuthState::Cancelled => {
                    return Err(con::CON_OWNER_CONFLICT);
                }
            }
            let denied = DeviceAuthorization {
                state: AuthState::Denied,
                ..a.clone()
            };
            let view = authorization_view(&denied, e);
            let (dz_b, node_b) = ids_of(a)?;
            let record = super::audit::record(
                e,
                c.store.console_id_bytes(),
                now,
                &device_draft(
                    CON_ENROLLMENT_DENIED,
                    super::audit::ACTION_DEVICE_AUTHORIZATIONS_DENY,
                    who,
                    node_b,
                    None,
                    Details::ConEnrollmentDenied(ConEnrollmentDenied {
                        authorization_id: dz_b.to_vec(),
                        node_id: node_b.to_vec(),
                    }),
                ),
            )?;
            Ok((vec![Rec::Authorization(denied), record], Ok(view)))
        })
    })
    .await;
    match done {
        Ok(Ok(Ok(view))) => {
            tracing::info!(
                f.device_authorization_id = %view.device_authorization_id,
                f.principal_id = %session.principal_id.to_text(),
                "console: device authorization denied"
            );
            json(200, &view)
        }
        Ok(Ok(Err(code))) => Answer::Problem(code, None),
        Ok(Err(e)) => store_answer(e, |code: ErrorCode| Answer::Problem(code, None)),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `POST /v1/system/device-authorizations/{dz}/redeem`.
pub(crate) async fn redeem(dz: &str, body: &[u8], console: &Arc<Console>) -> Answer {
    // an unknown dz and a wrong device_code answer alike: the concealed 404
    let concealed = || Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    let Some(req) = parse::<RedeemRequest>(body) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    let (Ok(dz_id), Some(code)) = (
        DeviceAuthorizationId::parse_text(dz),
        unb64(&req.device_code, true),
    ) else {
        return concealed();
    };
    let Some(sig) = unb64(&req.pop.sig_b64, false).filter(|_| req.pop.alg == POP_ALG) else {
        return Answer::Problem(id::ID_KEY_POSSESSION_FAILED, None);
    };
    let (c, dz, now) = (Arc::clone(console), dz.to_owned(), now_ms());
    let done = super::audit::blocking(move || {
        c.store.transact(|e: &Enrollment| {
            let Some(a) = e.authorization(&dz) else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            let stored = unhex(&a.device_code_sha256_hex).unwrap_or_default();
            if verify_slices_are_equal(&sha256(&[&code]), &stored).is_err() {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            }
            let (Some(spki), Some(nonce)) = (
                unhex(&a.mk_spki_hex),
                unhex(&a.request_nonce_hex).and_then(|n| <[u8; 32]>::try_from(n).ok()),
            ) else {
                return Err(err::ERR_INTERNAL);
            };
            if !verify(
                &spki,
                &redeem_digest(dz_id.as_bytes(), &nonce, req.poll_seq),
                &sig,
            ) {
                return Err(id::ID_KEY_POSSESSION_FAILED);
            }
            // §3.4.4: strictly increasing per authorization
            if req.poll_seq <= a.last_poll_seq {
                return Err(con::CON_REPLAY_REJECTED);
            }
            let polled = DeviceAuthorization {
                last_poll_seq: req.poll_seq,
                last_poll_unix_ms: now,
                ..a.clone()
            };
            match live_state(a, now) {
                // §3.4.6: a pending poll inside the interval (5 s, plus 5 s per slow_down so far) is slow_down, and the
                // third expires the authorization. Counted only after the device_code and the MK proof, so nobody but
                // the card can spend its slow_downs
                //
                // A pending or slow_down poll is poll bookkeeping: no C1 record (nv-stx3's ruling, 9 November 2026);
                // the third slow_down is the transition to Expired and writes its con.enrollment.expired record
                AuthState::Pending if too_soon(a, now) => {
                    let slow_downs = a.slow_downs.saturating_add(1);
                    if slow_downs >= MAX_SLOW_DOWNS {
                        let record = super::audit::record(
                            e,
                            c.store.console_id_bytes(),
                            now,
                            &expired_draft(a, OBSERVED_BY_REDEEM, super::audit::Who::Anonymous)?,
                        )?;
                        return Ok((
                            vec![
                                Rec::Authorization(DeviceAuthorization {
                                    state: AuthState::Expired,
                                    slow_downs,
                                    ..polled
                                }),
                                record,
                            ],
                            Err(con::CON_AUTHORIZATION_EXPIRED),
                        ));
                    }
                    Ok((
                        vec![Rec::Authorization(DeviceAuthorization {
                            slow_downs,
                            ..polled
                        })],
                        Err(con::CON_AUTHORIZATION_SLOW_DOWN),
                    ))
                }
                AuthState::Pending => Ok((
                    vec![Rec::Authorization(polled)],
                    Err(con::CON_AUTHORIZATION_PENDING),
                )),
                // the poll_seq is kept, as for every other state, so a replayed denied poll is CON_REPLAY_REJECTED; no
                // record (the deny is already con.enrollment.denied)
                AuthState::Denied => Ok((
                    vec![Rec::Authorization(polled)],
                    Err(con::CON_AUTHORIZATION_DENIED),
                )),
                // the transition (past its TTL, or superseded) with its record; an authorization already Expired
                // writes nothing, not even the poll_seq (its every later poll is expired anyway)
                AuthState::Expired | AuthState::Cancelled => match expire(
                    e,
                    c.store.console_id_bytes(),
                    now,
                    &polled,
                    OBSERVED_BY_REDEEM,
                    super::audit::Who::Anonymous,
                )? {
                    Some(recs) => Ok((recs, Err(con::CON_AUTHORIZATION_EXPIRED))),
                    None => Err(con::CON_AUTHORIZATION_EXPIRED),
                },
                AuthState::Approved if a.reauthorization => {
                    let previous = e.device(&a.node_id);
                    // §3.4.3 against the record as it is now (approve checked the approver's console:devices.recover)
                    let row = reauthorize(previous, a)?;
                    // the row must be the one approve decided: a same-key approval never redeems as a recovery (no
                    // devices.recover check, no old fingerprint shown) and a recovery approval never as a same-key one
                    if (row == Reauthorization::Recovery) != a.approved_as_recovery {
                        tracing::warn!(
                            f.device_authorization_id = %a.id,
                            f.node_id = %a.node_id,
                            f.refusal = "row_changed_since_approve",
                            "console: re-authorization refused at redeem (CON_OWNER_CONFLICT)"
                        );
                        return Err(con::CON_OWNER_CONFLICT);
                    }
                    let Some(d) = previous else {
                        return Err(con::CON_OWNER_CONFLICT);
                    };
                    let (Ok(node), Some(next_cg)) = (
                        NodeId::parse_text(&a.node_id),
                        d.credential_generation.checked_add(1),
                    ) else {
                        return Err(err::ERR_INTERNAL);
                    };
                    // SEAM-13 INV-ID-15: the credential is issued over the key this re-authorization's CSR proved, for
                    // this console, node and the binding's own generation (§3.6.3: a re-authorization keeps it)
                    let credential = match c.issuer.issue(
                        &spki,
                        &c.console_identity(),
                        &node,
                        d.binding_generation,
                        now / 1000,
                    ) {
                        Ok(cr) => cr,
                        Err(e) => {
                            tracing::error!(
                                f.device_authorization_id = %a.id,
                                f.error = %e,
                                "console: the management credential could not be issued"
                            );
                            return Err(err::ERR_INTERNAL);
                        }
                    };
                    // the approval's set is the binding's delegation from now on; its revision moves only if it changed
                    let delegation_revision = if a.delegated_actions == d.delegated_actions {
                        d.delegation_revision
                    } else {
                        d.delegation_revision
                            .checked_add(1)
                            .ok_or(con::CON_BINDING_STALE)?
                    };
                    // §3.4.3, §3.6.3: the same binding (ID and generation), credential_generation + 1, every earlier
                    // generation revoked (no overlap window: the old credential is not renewed but replaced); a recovery
                    // also records the new MK and its key_epoch
                    let device = RegisteredDevice {
                        mk_spki_hex: a.mk_spki_hex.clone(),
                        fingerprint: a.fingerprint.clone(),
                        key_epoch: match row {
                            Reauthorization::Recovery => a.key_epoch,
                            Reauthorization::SameKey => d.key_epoch,
                        },
                        credential_generation: next_cg,
                        credential_chain_der_hex: credential
                            .chain
                            .iter()
                            .map(|der| hex(der.as_ref()))
                            .collect(),
                        credential_not_after_unix_s: credential.not_after,
                        revoked_credential_floor: d
                            .revoked_credential_floor
                            .max(d.credential_generation),
                        previous_credential_generation: None,
                        previous_leaf_sha256_hex: None,
                        overlap_until_unix_ms: None,
                        last_renew_operation_key: None,
                        delegated_actions: a.delegated_actions.clone(),
                        delegation_revision,
                        pending_delegation: None,
                        state: "registered".to_owned(),
                        device_authorization_id: a.id.clone(),
                        revision: d.revision().saturating_add(1),
                        ..d.clone()
                    };
                    tracing::info!(
                        f.node_id = %device.node_id,
                        f.binding_generation = device.binding_generation,
                        f.credential_generation = device.credential_generation,
                        f.revoked_credential_floor = device.revoked_credential_floor,
                        f.recovery = row == Reauthorization::Recovery,
                        "console: binding re-authorized; the earlier credential generations are revoked"
                    );
                    let redeemed = DeviceAuthorization {
                        state: AuthState::Redeemed,
                        redeemed_unix_ms: Some(now),
                        ..polled
                    };
                    let record = super::audit::record(
                        e,
                        c.store.console_id_bytes(),
                        now,
                        &redeemed_draft(a, &device, DELIVERY_FIRST)?,
                    )?;
                    // one durable batch, as for a first registration; the old credential's live session ends after it
                    Ok((
                        vec![
                            Rec::Authorization(redeemed),
                            Rec::Device(device.clone()),
                            record,
                        ],
                        Ok((device, true)),
                    ))
                }
                AuthState::Approved => {
                    if registered_under_another_mk(e, a)
                        || e.device(&a.node_id)
                            .is_some_and(|d| d.binding_generation >= a.binding_generation)
                    {
                        return Err(con::CON_OWNER_CONFLICT);
                    }
                    let Ok(node) = NodeId::parse_text(&a.node_id) else {
                        return Err(err::ERR_INTERNAL);
                    };
                    // SEAM-13 INV-ID-15: the credential is issued over the key the CSR proved (MK), for this console,
                    // node and accepted generation (§3.6); the CA key signs inside the key store and never leaves it
                    // (INV-ID-14)
                    let credential = match c.issuer.issue(
                        &spki,
                        &c.console_identity(),
                        &node,
                        a.binding_generation,
                        now / 1000,
                    ) {
                        Ok(cr) => cr,
                        Err(e) => {
                            tracing::error!(
                                f.device_authorization_id = %a.id,
                                f.error = %e,
                                "console: the management credential could not be issued"
                            );
                            return Err(err::ERR_INTERNAL);
                        }
                    };
                    let previous = e.device(&a.node_id);
                    let device = RegisteredDevice {
                        node_id: a.node_id.clone(),
                        mk_spki_hex: a.mk_spki_hex.clone(),
                        fingerprint: a.fingerprint.clone(),
                        binding_generation: a.binding_generation,
                        credential_generation: 1,
                        delegation_revision: 1,
                        delegated_actions: a.delegated_actions.clone(),
                        state: "registered".to_owned(),
                        device_authorization_id: a.id.clone(),
                        registered_unix_ms: now,
                        credential_chain_der_hex: credential
                            .chain
                            .iter()
                            .map(|der| hex(der.as_ref()))
                            .collect(),
                        credential_not_after_unix_s: credential.not_after,
                        binding_id: None,
                        previous_credential_generation: None,
                        previous_leaf_sha256_hex: None,
                        overlap_until_unix_ms: None,
                        last_renew_operation_key: None,
                        // a re-registration of the node keeps its selection labels and groups (§3.15.1)
                        labels: previous.map(|p| p.labels.clone()).unwrap_or_default(),
                        groups: previous.map(|p| p.groups.clone()).unwrap_or_default(),
                        revision: previous.map_or(0, |p| p.revision().saturating_add(1)),
                        revoked_credential_floor: 0,
                        pending_delegation: None,
                        // ... and its desired state at its revision (§3.15.2; #1287 review M1): a revision that
                        // restarted at 0 would let an If-Match taken before the re-registration match again
                        desired: previous.and_then(|p| p.desired.clone()),
                        // a new binding has accepted no receipt: the revision's receipt is due again (§3.15.3)
                        desired_receipt: None,
                        desired_state_revision_seen: None,
                        // role facts come from the new binding's first HELLO (RE-6), never from the old record
                        observed_roles: Vec::new(),
                        role_assignment: false,
                        roles_as_of_unix_ms: None,
                        // the registered MK's epoch, which a later recovery must exceed (§3.4.3)
                        key_epoch: a.key_epoch,
                    };
                    let redeemed = DeviceAuthorization {
                        state: AuthState::Redeemed,
                        redeemed_unix_ms: Some(now),
                        ..polled
                    };
                    let record = super::audit::record(
                        e,
                        c.store.console_id_bytes(),
                        now,
                        &redeemed_draft(a, &device, DELIVERY_FIRST)?,
                    )?;
                    // one durable batch: the consumption, the registration and its credential (§3.4.4, single use), and
                    // its C1 record
                    Ok((
                        vec![
                            Rec::Authorization(redeemed),
                            Rec::Device(device.clone()),
                            record,
                        ],
                        Ok((device, false)),
                    ))
                }
                AuthState::Redeemed => {
                    let within = a
                        .redeemed_unix_ms
                        .is_some_and(|t| now.saturating_sub(t) <= REDELIVER_MS);
                    match e.device(&a.node_id) {
                        // INV-CON-06: the stored credential, never a new one; the poll's write carries its
                        // con.enrollment.redeemed record with delivery 2 (nv-stx3's ruling, 9 November 2026)
                        Some(d)
                            if within
                                && d.device_authorization_id == a.id
                                && !d.credential_chain_der_hex.is_empty() =>
                        {
                            let record = super::audit::record(
                                e,
                                c.store.console_id_bytes(),
                                now,
                                &redeemed_draft(a, d, DELIVERY_REDELIVERY)?,
                            )?;
                            Ok((
                                vec![Rec::Authorization(polled), record],
                                Ok((d.clone(), false)),
                            ))
                        }
                        _ => Err(con::CON_AUTHORIZATION_CONSUMED),
                    }
                }
            }
        })
    })
    .await;
    match done {
        Ok(Ok(Ok((device, reauthorized)))) => {
            if reauthorized {
                // §3.4.3: the old credential is revoked; a live session under it ends now that the batch is durable
                console.channels.revoke(&device.node_id);
            }
            tracing::info!(
                f.node_id = %device.node_id,
                f.binding_generation = device.binding_generation,
                "console: device authorization redeemed; device registered"
            );
            console.redeem_body(&device).map_or_else(
                || Answer::Problem(err::ERR_INTERNAL, None),
                |b| json(200, &b),
            )
        }
        Ok(Ok(Err(code))) => {
            // nvstx_console_enrollment_polls_total{answer} (nv-stx3 ruling K1): only the pending arm answers
            // CON_AUTHORIZATION_PENDING and only the slow_down arm's non-expiring branch CON_AUTHORIZATION_SLOW_DOWN.
            // Counted here, once the poll's record is durable, so a failed store write counts no answer it never sent
            if code == con::CON_AUTHORIZATION_PENDING {
                console.enrollment_polls.count(PollAnswer::Pending);
            } else if code == con::CON_AUTHORIZATION_SLOW_DOWN {
                console.enrollment_polls.count(PollAnswer::SlowDown);
            }
            Answer::Problem(code, None)
        }
        Ok(Err(e)) => store_answer(e, |code| Answer::Problem(code, None)),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `GET /v1/system/registered-devices`.
/// `GET /v1/system/registered-devices[?…]` (§11: filters `label` and `group` in this slice): each `label=<key>:<value>`
/// and `group=gp_…` must hold (AND; a filter may repeat). Any other key, an empty query or a malformed value is
/// `ERR_MALFORMED_MESSAGE`.
pub(crate) fn devices(query: Option<&str>, console: &Console) -> Answer {
    let (mut labels, mut groups) = (Vec::new(), Vec::new());
    if let Some(q) = query {
        for kv in q.split('&') {
            match kv.split_once('=') {
                Some(("label", v)) => match v.split_once(':') {
                    Some((k, v)) if label_key_ok(k) && label_value_ok(v) => labels.push((k, v)),
                    _ => return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None),
                },
                Some(("group", g)) if DeviceGroupId::parse_text(g).is_ok() => groups.push(g),
                _ => return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None),
            }
        }
    }
    let selected = |d: &RegisteredDevice| {
        labels
            .iter()
            .all(|(k, v)| d.labels.get(*k).is_some_and(|x| x == v))
            && groups.iter().all(|g| d.groups.iter().any(|x| x == g))
    };
    match console.store.read(|e| {
        e.devices
            .iter()
            .filter(|d| selected(d))
            .map(|d| device_view(d, &console.channels))
            .collect::<Vec<_>>()
    }) {
        Ok(items) => json(200, &Items { items }),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `GET /v1/system/registered-devices/{node_id}`.
/// §3.15.1: at most 32 labels and 32 groups.
const MAX_SELECTORS: usize = 32;

/// A label key: 1-63 bytes of `[a-z0-9._/-]`.
fn label_key_ok(k: &str) -> bool {
    (1..=63).contains(&k.len())
        && k.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'/' | b'-')
        })
}

/// A label value: 0-63 bytes of `[A-Za-z0-9._-]`.
fn label_value_ok(v: &str) -> bool {
    v.len() <= 63
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The §11 PATCH body: each field present replaces that set whole.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DevicePatch {
    #[serde(default)]
    labels: Option<BTreeMap<String, String>>,
    #[serde(default)]
    groups: Option<Vec<String>>,
    #[serde(default)]
    delegated_actions: Option<Vec<String>>,
}

/// A `delegated_actions` value: 1..=8 known action-group names, as names in `ActionGroup` order without repeats.
fn approval(names: &[String]) -> Option<Vec<String>> {
    if names.is_empty() || names.len() > ActionGroup::ALL.len() {
        return None;
    }
    let mut groups = names
        .iter()
        .map(|n| ActionGroup::from_name(n))
        .collect::<Option<Vec<_>>>()?;
    groups.sort();
    groups.dedup();
    Some(groups.iter().map(|g| g.name().to_owned()).collect())
}

/// The delegation ceiling (per SEAM-23 §3.4.3: `delegated_actions` ⊆ `requested_actions`): a card is only ever
/// delegated actions it requested. The one check both approve and the device PATCH use, so the two cannot drift.
fn within_requested(delegated: &[String], requested: &[String]) -> bool {
    delegated.iter().all(|d| requested.contains(d))
}

/// The console-role ceiling (per SEAM-23 §3.5.3: a production console never delegates `dev`): only a PDK console
/// ([`ROLE_PDK`]) may delegate the `dev` group; any other role byte, production or one this build does not know, never
/// does. Approve, the device PATCH and a consumed enrollment grant all use it, beside [`within_requested`].
pub(crate) fn role_delegates(role: u8, delegated: &[String]) -> bool {
    role == ROLE_PDK || !delegated.iter().any(|d| d == ActionGroup::Dev.name())
}

/// `PATCH /v1/system/registered-devices/{device_id}` (§11 `console:devices.admin`; labels, groups and
/// `delegated_actions`): `If-Match: "r<revision>"` is required (missing: 428 `ERR_PRECONDITION_REQUIRED`; another
/// revision or form: 412 `ERR_REVISION_CONFLICT`, nothing written). The session must be unrestricted and not under
/// `must_change`. Answers the device's view at the next revision.
///
/// `delegated_actions` (WP-D1-01 T5b; owner rulings R-C3-2..R-C3-4) is first stored as the device's pending change at
/// the stored delegation revision + 1, which narrows the console's own use at once. A set that is not within the card's
/// `requested_actions` (the approve ceiling, [`within_requested`]) is `CON_ACTION_NOT_DELEGATED` with nothing written;
/// a second change while one is
/// pending is `CON_CHANNEL_BUSY`, and a revoked or removed device 409 `CON_CREDENTIAL_REVOKED`. With a live session
/// the change goes to the card as `con.delegation.update`: its 200 answers 200 with the card's effective set and the
/// new revision, its refusal is relayed with the pending change cleared, and no answer (a timeout or a disconnect)
/// answers 202 with the change still pending. Without one, a narrowing answers 202 pending, sent after the card's next
/// HELLO; a widening is `CON_CHANNEL_DISCONNECTED` (each at its own status) with nothing written.
pub(crate) async fn patch_device(
    node_id: &str,
    if_match: Option<&str>,
    body: &[u8],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if let Err(code) = grants::admit(session, console) {
        return Answer::Problem(code, None);
    }
    let Some(if_match) = if_match else {
        return Answer::Problem(err::ERR_PRECONDITION_REQUIRED, None);
    };
    let Some(req) = parse::<DevicePatch>(body) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    if req.labels.is_none() && req.groups.is_none() && req.delegated_actions.is_none() {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    }
    let delegated = match req.delegated_actions.as_deref() {
        None => None,
        Some(names) => match approval(names) {
            Some(a) => Some(a),
            None => return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None),
        },
    };
    // D329a-R4: a production console's ceiling excludes dev; nothing is written
    if let Err(code) = super::role::refuse_dev_on_production(
        console,
        delegated.iter().flatten().map(String::as_str),
    ) {
        return Answer::Problem(code, None);
    }
    if req.labels.as_ref().is_some_and(|l| {
        l.len() > MAX_SELECTORS || !l.iter().all(|(k, v)| label_key_ok(k) && label_value_ok(v))
    }) {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    }
    let groups = match req.groups {
        None => None,
        Some(g) => {
            if g.len() > MAX_SELECTORS || !g.iter().all(|x| DeviceGroupId::parse_text(x).is_ok()) {
                return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
            }
            let mut g = g;
            g.sort();
            g.dedup();
            Some(g)
        }
    };
    let sent = delegated.is_some();
    // the fields this PATCH replaces, as con.device.updated's codes (1 labels, 2 groups, 3 delegated_actions), never
    // their values
    let changed: Vec<u8> = [
        (req.labels.is_some(), 1u8),
        (groups.is_some(), 2),
        (delegated.is_some(), 3),
    ]
    .into_iter()
    .filter_map(|(present, code)| present.then_some(code))
    .collect();
    let who = super::audit::admin(session);
    let now = now_ms();
    let (c, node_id, if_match) = (Arc::clone(console), node_id.to_owned(), if_match.to_owned());
    let done = super::audit::blocking(move || {
        c.store.transact(|e: &Enrollment| {
            let Some(d) = e.device(&node_id) else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            if if_match != format!("\"r{}\"", d.revision()) {
                return Err(err::ERR_REVISION_CONFLICT);
            }
            super::groups::all_exist(e, groups.as_deref())?;
            let pending_delegation = match delegated {
                None => d.pending_delegation.clone(),
                Some(approval) => {
                    if !channel::not_revoked(d, d.credential_generation) {
                        return Err(con::CON_CREDENTIAL_REVOKED);
                    }
                    // the approve ceiling holds here too: never past what the card requested at its enrollment (an
                    // authorization that cannot be found fails closed), and nothing is written
                    let requested = e
                        .authorization(&d.device_authorization_id)
                        .map(|a| a.requested_actions.as_slice());
                    if !requested.is_some_and(|r| within_requested(&approval, r))
                        || !role_delegates(c.store.identity().role, &approval)
                    {
                        return Err(con::CON_ACTION_NOT_DELEGATED);
                    }
                    if d.pending_delegation.is_some() {
                        return Err(con::CON_CHANNEL_BUSY);
                    }
                    // R-C3-3: a widening needs the card now; a narrowing may wait for it
                    let narrowing = approval.iter().all(|a| d.delegated_actions.contains(a));
                    if !narrowing && !c.channels.is_live(&node_id) {
                        return Err(con::CON_CHANNEL_DISCONNECTED);
                    }
                    let proposed = d
                        .delegation_revision
                        .checked_add(1)
                        .ok_or(con::CON_BINDING_STALE)?;
                    Some(PendingDelegation { approval, proposed })
                }
            };
            let next = RegisteredDevice {
                labels: req.labels.unwrap_or_else(|| d.labels.clone()),
                groups: groups.unwrap_or_else(|| d.groups.clone()),
                revision: d.revision().saturating_add(1),
                pending_delegation,
                ..d.clone()
            };
            let node = NodeId::parse_text(&next.node_id).map_err(|_| err::ERR_INTERNAL)?;
            let binding = next
                .binding_id
                .as_deref()
                .map(ConsoleBindingId::parse_text)
                .transpose()
                .map_err(|_| err::ERR_INTERNAL)?
                .map(|b| *b.as_bytes());
            let record = super::audit::record(
                e,
                c.store.console_id_bytes(),
                now,
                &device_draft(
                    CON_DEVICE_UPDATED,
                    super::audit::ACTION_REGISTERED_DEVICES_UPDATE,
                    who,
                    *node.as_bytes(),
                    binding,
                    Details::ConDeviceUpdated(ConDeviceUpdated {
                        node_id: node.as_bytes().to_vec(),
                        changed_fields: changed,
                    }),
                ),
            )?;
            Ok((vec![Rec::Device(next.clone()), record], next))
        })
    })
    .await;
    match done {
        Ok(Ok(d)) => {
            tracing::info!(
                f.node_id = %d.node_id,
                f.principal_id = %session.principal_id.to_text(),
                f.revision = d.revision,
                "console: registered device changed"
            );
            let Some(pending) = sent.then(|| d.pending_delegation.clone()).flatten() else {
                return json(200, &device_view(&d, &console.channels));
            };
            delegate(&d.node_id, pending, console).await
        }
        Ok(Err(e)) => store_answer(e, |code: ErrorCode| Answer::Problem(code, None)),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// How long the PATCH waits for the card's answer: half the HTTP request deadline, so the admin always gets 202 with the
/// change pending rather than a dropped connection (#1244 review M1). The session keeps waiting for the answer up to
/// the update's own ttl (`DELEGATION_TTL_MS`) and stores a late one.
const DELEGATION_REPLY_WAIT: std::time::Duration =
    std::time::Duration::from_secs(super::REQUEST_DEADLINE.as_secs() / 2);

/// Sends the stored pending change to the device's live session and answers its outcome (R-C3-2): 200 applied, the
/// card's refusal, or 202 while it stays pending (no session, no answer within [`DELEGATION_REPLY_WAIT`], or a
/// disconnect).
async fn delegate(node_id: &str, pending: PendingDelegation, console: &Arc<Console>) -> Answer {
    let settled = match console.channels.send_delegation(node_id, pending) {
        Ok(rx) => tokio::time::timeout(DELEGATION_REPLY_WAIT, rx)
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or(Settled::Unknown),
        Err(_) => Settled::Unknown,
    };
    if let Settled::Refused(code) = settled {
        return Answer::Problem(code, None);
    }
    let status = if settled == Settled::Applied {
        200
    } else {
        202
    };
    match console
        .store
        .read(|e| e.device(node_id).map(|d| device_view(d, &console.channels)))
    {
        Ok(Some(v)) => json(status, &v),
        Ok(None) => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// Which administrator action ends a device's management (§3.6.2, §3.7.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EndManagement {
    /// `POST …/{device_id}/credentials/revoke`: every issued generation revoked, state `revoked`.
    Revoke,
    /// `DELETE …/{device_id}`: revoked if not already, then a `removed` tombstone (node, `MK`, generations and floor
    /// kept; the card's data is never touched).
    Remove,
}

/// The revoke and remove routes (§3.6.2, §3.7.3; `console:devices.admin`). The session must be unrestricted and not
/// under `must_change`. Revoke takes `{reason}` (at most 256 bytes, not stored); remove takes no body. The record, its
/// floor (the highest credential generation issued) and one `con.binding.revoked` / `con.binding.removed` audit
/// record are one durable batch; then a live session of the device gets `SESSION_ERROR(CON_CREDENTIAL_REVOKED)` and
/// closes, and the channel refuses it from then on. A repeat (revoking a revoked or removed device, removing a removed
/// one) answers the view and writes nothing. Answers the device's view.
pub(crate) async fn end_management(
    node_id: &str,
    action: EndManagement,
    body: &[u8],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if let Err(code) = grants::admit(session, console) {
        return Answer::Problem(code, None);
    }
    let body_ok = match action {
        EndManagement::Revoke => parse::<DenyRequest>(body).is_some_and(|r| r.reason.len() <= 256),
        EndManagement::Remove => body.is_empty(),
    };
    if !body_ok {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    }
    let (c, node_id, now) = (Arc::clone(console), node_id.to_owned(), now_ms());
    let who = super::audit::Who::Admin {
        principal: *session.principal_id.as_bytes(),
        session: Some(*session.session_id.as_bytes()),
    };
    let done = super::audit::blocking(move || {
        c.store.transact(|e: &Enrollment| {
            let Some(d) = e.device(&node_id) else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            let (state, kind, audit_action) = match action {
                EndManagement::Revoke => (
                    channel::REVOKED,
                    CON_BINDING_REVOKED,
                    super::audit::ACTION_BINDINGS_REVOKE,
                ),
                EndManagement::Remove => (
                    channel::REMOVED,
                    CON_BINDING_ADMIN_REMOVED,
                    super::audit::ACTION_BINDINGS_DELETE,
                ),
            };
            let repeat = d.state == state
                || (action == EndManagement::Revoke && d.state == channel::REMOVED);
            if repeat {
                return Ok((Vec::new(), (d.clone(), false)));
            }
            let next = RegisteredDevice {
                state: state.to_owned(),
                revoked_credential_floor: d.revoked_credential_floor.max(d.credential_generation),
                // nothing earlier stays admissible
                previous_credential_generation: None,
                previous_leaf_sha256_hex: None,
                overlap_until_unix_ms: None,
                ..d.clone()
            };
            // C1a: the card (its node scope) and the binding the console learned from its HELLO as the target
            let node = NodeId::parse_text(&next.node_id).map_err(|_| err::ERR_INTERNAL)?;
            let binding = next
                .binding_id
                .as_deref()
                .map(ConsoleBindingId::parse_text)
                .transpose()
                .map_err(|_| err::ERR_INTERNAL)?;
            let audit = super::audit::record(
                e,
                c.store.console_id_bytes(),
                now,
                &super::audit::Draft {
                    kind,
                    action: audit_action,
                    who,
                    what: super::audit::What::Device {
                        node: *node.as_bytes(),
                        binding: binding.map(|b| *b.as_bytes()),
                    },
                    refused: None,
                    details: None,
                },
            )?;
            Ok((vec![Rec::Device(next.clone()), audit], (next, true)))
        })
    })
    .await;
    match done {
        Ok(Ok((d, written))) => {
            // after the batch is durable: the live session, if any, is ended (a repeat ends one opened since, too)
            console.channels.revoke(&d.node_id);
            if written {
                tracing::info!(
                    f.node_id = %d.node_id,
                    f.principal_id = %session.principal_id.to_text(),
                    f.state = %d.state,
                    f.revoked_credential_floor = d.revoked_credential_floor,
                    "console: device management ended"
                );
            }
            json(200, &device_view(&d, &console.channels))
        }
        Ok(Err(e)) => store_answer(e, |code: ErrorCode| Answer::Problem(code, None)),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

pub(crate) fn device(node_id: &str, console: &Console) -> Answer {
    match console
        .store
        .read(|e| e.device(node_id).map(|d| device_view(d, &console.channels)))
    {
        Ok(Some(v)) => json(200, &v),
        Ok(None) => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}
