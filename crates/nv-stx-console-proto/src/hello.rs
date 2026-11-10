//! The `HELLO` (card → console, SEAM-23 §3.10.1) and `HELLO_ACK` (console → card, §3.10.2) bodies, the 128-bit
//! [`FeatureSet`] (§3.10.3) and the negotiated [`ChannelLimits`] (§3.14.6).
//!
//! Both bodies follow the §3.9.3 rules in [`crate::cbor`]: deterministic CBOR, integer keys, key `0` the critical-keys
//! array, unlisted unknown keys ignored. Nested maps ignore unlisted unknown keys too (SEAM-23 owner ruling R-C1).
//!
//! The seam gives the §3.14.6 limits no key numbers. This crate numbers them in the table's row order (1
//! `max_frame_body` .. 9 GOAWAY drain), every one required. The seam text owes that row.

use std::num::NonZeroU64;

use nv_stx_dcbor::DValue;
use nv_stx_types::ArtifactDigest;
use nv_stx_types::id::{ChannelSessionId, ConsoleBindingId, ConsoleId, NodeId, OperationId};

use crate::binding::ConsoleRole;
use crate::cbor::{
    BodyError, Res, array, body, boolean, bytes, decode_value, encode_body, field, fixed, id16,
    need, nested_map, text, u, uint,
};
use crate::frame::HARD_MAX_FRAME_BODY;

/// The `proto` major this crate speaks; any other is refused.
pub const PROTO_MAJOR: u64 = 1;
/// The `proto` minor this crate implements.
pub const PROTO_MINOR: u64 = 0;
/// HELLO key 4: the only authority scope a channel carries ([ARCH] DIST §4 L115).
pub const AUTHORITY_SCOPE: &str = "node";
/// HELLO key 21: the most pending operations a HELLO lists.
pub const MAX_PENDING_OPERATIONS: usize = 64;
/// The shortest `idempotency_key`, in bytes (§3.11.1 key 9, SEAM-20 §3.16).
pub const MIN_IDEMPOTENCY_KEY: usize = 16;
/// The longest `idempotency_key`, in bytes.
pub const MAX_IDEMPOTENCY_KEY: usize = 128;
/// HELLO_ACK key 9 default.
pub const DEFAULT_HEARTBEAT_MS: u64 = 30_000;

/// HELLO's highest key.
const HELLO_LAST: u64 = 24;
/// HELLO_ACK's highest key.
const ACK_LAST: u64 = 12;

/// The §3.10.3 bit numbers (`schemas/rpc/console/v1/features.toml`).
pub mod feature {
    /// v1 framing and envelopes (M0).
    pub const CHANNEL_CORE: u8 = 0;
    /// `DATA` frames and windows (M0).
    pub const CHANNEL_DATA: u8 = 1;
    /// `EVENT` frames (M0).
    pub const CHANNEL_EVENTS: u8 = 2;
    /// Card-originated `con.*` operations (M0).
    pub const CHANNEL_CARD_REQUESTS: u8 = 3;
    /// `dev.*` operations, SEAM-17 (DEV-1).
    pub const CHANNEL_DEV: u8 = 4;
    /// §3.15.3 desired-state receipts (M1).
    pub const CHANNEL_DESIRED_STATE_RECEIPT: u8 = 5;
    /// §3.7.2 transfer (M1).
    pub const CHANNEL_TRANSFER: u8 = 6;
    /// §3.8 alternate transport (M1, if OD-CON-02 adopts it).
    pub const TRANSPORT_PULL: u8 = 7;
    /// §3.8 direct transport (M3, optional).
    pub const TRANSPORT_DIRECT: u8 = 8;

    /// Every named bit: (bit, name, first stage).
    pub const NAMED: [(u8, &str, &str); 9] = [
        (CHANNEL_CORE, "channel.core", "M0"),
        (CHANNEL_DATA, "channel.data", "M0"),
        (CHANNEL_EVENTS, "channel.events", "M0"),
        (CHANNEL_CARD_REQUESTS, "channel.card-requests", "M0"),
        (CHANNEL_DEV, "channel.dev", "DEV-1"),
        (
            CHANNEL_DESIRED_STATE_RECEIPT,
            "channel.desired-state-receipt",
            "M1",
        ),
        (CHANNEL_TRANSFER, "channel.transfer", "M1"),
        (TRANSPORT_PULL, "transport.pull", "M1"),
        (TRANSPORT_DIRECT, "transport.direct", "M3"),
    ];
}

/// A 128-bit feature set, on the wire a `bstr .size 16` holding the set as a big-endian unsigned integer: bit `n` is
/// `1 << n`, so bit 0 is the low bit of the last byte.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FeatureSet(u128);

impl FeatureSet {
    /// No bits.
    pub const EMPTY: FeatureSet = FeatureSet(0);
    /// Every bit §3.10.3 names (0-8). Knowing a bit is not supporting it: a card passes its supported set to
    /// [`HelloAck::unknown_required`].
    pub const KNOWN_V1: FeatureSet = FeatureSet(0x1FF);

    /// The set with exactly these bits.
    pub const fn from_bits(bits: u128) -> Self {
        FeatureSet(bits)
    }

    /// The raw bits.
    pub const fn bits(self) -> u128 {
        self.0
    }

    /// This set plus `bit`; a bit above 127 adds nothing.
    pub const fn with(self, bit: u8) -> Self {
        match 1u128.checked_shl(bit as u32) {
            Some(b) => FeatureSet(self.0 | b),
            None => self,
        }
    }

    /// Whether `bit` is set.
    pub const fn contains(self, bit: u8) -> bool {
        match 1u128.checked_shl(bit as u32) {
            Some(b) => self.0 & b != 0,
            None => false,
        }
    }

    /// Whether no bit is set.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The bits of `self` outside `known`.
    pub const fn unknown_in(self, known: FeatureSet) -> FeatureSet {
        FeatureSet(self.0 & !known.0)
    }

    /// The wire bytes.
    pub const fn to_bytes(self) -> [u8; 16] {
        self.0.to_be_bytes()
    }

    /// From the wire bytes.
    pub const fn from_bytes(b: [u8; 16]) -> Self {
        FeatureSet(u128::from_be_bytes(b))
    }
}

/// HELLO key 12: the SEAM-19 `NodeMode` the card reports, as its channel wire code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModeCode {
    /// 0
    Production,
    /// 1
    EnteringDevelopment,
    /// 2
    Development,
    /// 3
    Disabling,
    /// 4
    ProductionIneligible,
}

impl ModeCode {
    /// The wire code.
    pub const fn code(self) -> u64 {
        match self {
            ModeCode::Production => 0,
            ModeCode::EnteringDevelopment => 1,
            ModeCode::Development => 2,
            ModeCode::Disabling => 3,
            ModeCode::ProductionIneligible => 4,
        }
    }

    /// From the wire code.
    pub fn from_code(c: u64) -> Option<Self> {
        match c {
            0 => Some(ModeCode::Production),
            1 => Some(ModeCode::EnteringDevelopment),
            2 => Some(ModeCode::Development),
            3 => Some(ModeCode::Disabling),
            4 => Some(ModeCode::ProductionIneligible),
            _ => None,
        }
    }
}

/// HELLO_ACK key 7.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialStatus {
    /// 0
    Ok,
    /// 1: renew now.
    RenewNow,
    /// 2: superseded (overlap).
    Superseded,
}

impl CredentialStatus {
    /// The wire code.
    pub const fn code(self) -> u64 {
        match self {
            CredentialStatus::Ok => 0,
            CredentialStatus::RenewNow => 1,
            CredentialStatus::Superseded => 2,
        }
    }

    /// From the wire code.
    pub fn from_code(c: u64) -> Option<Self> {
        match c {
            0 => Some(CredentialStatus::Ok),
            1 => Some(CredentialStatus::RenewNow),
            2 => Some(CredentialStatus::Superseded),
            _ => None,
        }
    }
}

/// The §3.14.6 limits: a HELLO's offer (key 23) or a HELLO_ACK's negotiated minima (key 8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelLimits {
    /// Key 1: `max_frame_body`, bytes.
    pub max_frame_body: u32,
    /// Key 2: the largest inline body, bytes.
    pub inline_body: u32,
    /// Key 3: console-originated concurrent streams.
    pub console_streams: u32,
    /// Key 4: card-originated concurrent streams.
    pub card_streams: u32,
    /// Key 5: the stream window, bytes.
    pub stream_window: u32,
    /// Key 6: the session window, bytes.
    pub session_window: u32,
    /// Key 7: the request `ttl_ms`.
    pub request_ttl_ms: u32,
    /// Key 8: the handshake (TCP + TLS + HELLO) limit, ms.
    pub handshake_ms: u32,
    /// Key 9: the `GOAWAY` drain, ms.
    pub goaway_drain_ms: u32,
}

/// Per key 1..=9: the smallest and largest value and the refusal text. The largest is the §3.14.6 hard cap; the
/// smallest `max_frame_body` is the §3.26 `channel.max_frame_body_bytes` floor, and every other limit is at least 1.
const LIMIT_RANGES: [(u32, u32, &str); 9] = [
    (
        16 * 1024,
        HARD_MAX_FRAME_BODY,
        "limits key 1 max_frame_body is outside 16 KiB..1 MiB",
    ),
    (
        1,
        64 * 1024,
        "limits key 2 inline body is outside 1..64 KiB",
    ),
    (1, 64, "limits key 3 console streams is outside 1..64"),
    (1, 8, "limits key 4 card streams is outside 1..8"),
    (
        1,
        4 * 1024 * 1024,
        "limits key 5 stream window is outside 1..4 MiB",
    ),
    (
        1,
        32 * 1024 * 1024,
        "limits key 6 session window is outside 1..32 MiB",
    ),
    (
        1,
        900_000,
        "limits key 7 request ttl_ms is outside 1..900000",
    ),
    (1, 30_000, "limits key 8 handshake ms is outside 1..30000"),
    (
        1,
        120_000,
        "limits key 9 GOAWAY drain ms is outside 1..120000",
    ),
];

impl ChannelLimits {
    /// The §3.14.6 defaults.
    pub const DEFAULT: ChannelLimits = ChannelLimits {
        max_frame_body: 256 * 1024,
        inline_body: 64 * 1024,
        console_streams: 16,
        card_streams: 4,
        stream_window: 1024 * 1024,
        session_window: 8 * 1024 * 1024,
        request_ttl_ms: 60_000,
        handshake_ms: 10_000,
        goaway_drain_ms: 30_000,
    };

    /// The §3.14.6 hard caps.
    pub const HARD_CAP: ChannelLimits = ChannelLimits {
        max_frame_body: HARD_MAX_FRAME_BODY,
        inline_body: 64 * 1024,
        console_streams: 64,
        card_streams: 8,
        stream_window: 4 * 1024 * 1024,
        session_window: 32 * 1024 * 1024,
        request_ttl_ms: 900_000,
        handshake_ms: 30_000,
        goaway_drain_ms: 120_000,
    };

    /// The values in key order 1..=9.
    pub const fn to_array(&self) -> [u32; 9] {
        [
            self.max_frame_body,
            self.inline_body,
            self.console_streams,
            self.card_streams,
            self.stream_window,
            self.session_window,
            self.request_ttl_ms,
            self.handshake_ms,
            self.goaway_drain_ms,
        ]
    }

    /// From values in key order 1..=9.
    pub const fn from_array(a: [u32; 9]) -> Self {
        let [
            max_frame_body,
            inline_body,
            console_streams,
            card_streams,
            stream_window,
            session_window,
            request_ttl_ms,
            handshake_ms,
            goaway_drain_ms,
        ] = a;
        ChannelLimits {
            max_frame_body,
            inline_body,
            console_streams,
            card_streams,
            stream_window,
            session_window,
            request_ttl_ms,
            handshake_ms,
            goaway_drain_ms,
        }
    }

    /// Every limit inside its range.
    ///
    /// # Errors
    /// `Rule` naming the first limit outside its range.
    pub fn validate(&self) -> Result<(), BodyError> {
        for (v, (lo, hi, what)) in self.to_array().into_iter().zip(LIMIT_RANGES) {
            if v < lo || v > hi {
                return Err(BodyError::Rule(what));
            }
        }
        Ok(())
    }

    /// The negotiated limits: the minimum of both offers, field by field (§3.14.6).
    pub fn negotiate(&self, other: &ChannelLimits) -> ChannelLimits {
        let (a, b) = (self.to_array(), other.to_array());
        let mut out = [0u32; 9];
        for ((o, x), y) in out.iter_mut().zip(a).zip(b) {
            *o = x.min(y);
        }
        ChannelLimits::from_array(out)
    }

    fn value(&self) -> DValue {
        DValue::Map(
            self.to_array()
                .into_iter()
                .zip(1u64..)
                .map(|(v, k)| (u(k), u(u64::from(v))))
                .collect(),
        )
    }

    fn decode(v: &DValue, what: &'static str) -> Res<Self> {
        let e = nested_map(v, what)?;
        let mut out = [0u32; 9];
        for ((slot, (lo, hi, rule)), k) in out.iter_mut().zip(LIMIT_RANGES).zip(1u64..) {
            let n = uint(need(e, k, rule)?, rule)?;
            if n < u64::from(lo) || n > u64::from(hi) {
                return Err(BodyError::Rule(rule));
            }
            *slot = u32::try_from(n).map_err(|_| BodyError::Rule(rule))?;
        }
        Ok(ChannelLimits::from_array(out))
    }
}

/// HELLO key 14: the process instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessInstance {
    /// The kernel boot ID (16 bytes, any value).
    pub boot_id: [u8; 16],
    /// Counts process starts within the boot.
    pub start_counter: u64,
}

/// One role's readiness in HELLO key 20.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleReadiness {
    /// Key 1: the role name.
    pub role: String,
    /// Key 2: the role's readiness state code.
    pub state: u64,
}

/// HELLO key 20.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Readiness {
    /// Key 1.
    pub management_ready: bool,
    /// Key 2.
    pub data_ready: bool,
    /// Key 3: the card's assigned SEAM-11 `DeploymentRole`s by their text forms (SEAM-23 owner ruling RE-1, 10 November
    /// 2026), each with its readiness state code.
    pub roles: Vec<RoleReadiness>,
    /// Key 4 `role_assignment` (RE-1): `true` only when the card has a role-assignment source, so that key 3 is its
    /// assignment. Written only when `true`; absent reads as `false` ("no source"), and so does any value other than
    /// `true` (an encoder older than the key may have put anything under the then-unlisted key 4, which R-C1 ignored).
    /// An additive nested key: no `proto` minor bump.
    pub role_assignment: bool,
}

/// One entry of HELLO key 21: a non-terminal operation started over a channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingOperation {
    /// Key 1.
    pub op_id: OperationId,
    /// Key 2: 16-128 bytes.
    pub idempotency_key: String,
    /// Key 3.
    pub state: u64,
}

/// HELLO key 22.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resume {
    /// Key 1.
    pub last_session_id: ChannelSessionId,
    /// Key 2.
    pub last_console_seq_acked: u64,
}

/// The `HELLO` body (§3.10.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hello {
    /// Key 1: `[1, proto_minor]`.
    pub proto_minor: u64,
    /// Key 2.
    pub features_required: FeatureSet,
    /// Key 3.
    pub features_supported: FeatureSet,
    /// Key 5: must equal the client certificate SAN (checked by the console, not here).
    pub node_id: NodeId,
    /// Key 6.
    pub binding_id: ConsoleBindingId,
    /// Key 7: the expected console.
    pub console_id: ConsoleId,
    /// Key 8.
    pub binding_generation: NonZeroU64,
    /// Key 9.
    pub credential_generation: NonZeroU64,
    /// Key 10.
    pub delegation_revision: u64,
    /// Key 11.
    pub key_epoch: u64,
    /// Key 12.
    pub mode: ModeCode,
    /// Key 13: 1 on a card that never entered development mode, never 0.
    pub development_epoch: NonZeroU64,
    /// Key 14.
    pub process: ProcessInstance,
    /// Key 15: the running core's artifact digest.
    pub loaded_core: ArtifactDigest,
    /// Key 16.
    pub core_generation: u64,
    /// Key 17.
    pub journal_high_seq: u64,
    /// Key 18: SHA-256 of the canonical `/v1/capabilities` document.
    pub capabilities_digest: [u8; 32],
    /// Key 19.
    pub inventory_revision: u64,
    /// Key 20.
    pub readiness: Readiness,
    /// Key 21: at most [`MAX_PENDING_OPERATIONS`].
    pub pending_operations: Vec<PendingOperation>,
    /// Key 22.
    pub resume: Option<Resume>,
    /// Key 23.
    pub limits_offer: ChannelLimits,
    /// Key 24.
    pub desired_state_revision_seen: Option<u64>,
    /// Key 0: the critical keys, strictly ascending; empty means key 0 is absent.
    pub critical_keys: Vec<u64>,
}

fn proto_value(minor: u64) -> DValue {
    DValue::Array(vec![u(PROTO_MAJOR), u(minor)])
}

fn decode_proto(v: &DValue) -> Res<u64> {
    match array(v, "key 1 proto is not an array")? {
        [DValue::Uint(PROTO_MAJOR), DValue::Uint(minor)] => Ok(*minor),
        _ => Err(BodyError::Rule("key 1 proto is not [1, minor]")),
    }
}

fn features(v: &DValue, what: &'static str) -> Res<FeatureSet> {
    fixed::<16>(v, what).map(FeatureSet::from_bytes)
}

fn nonzero(v: &DValue, what: &'static str) -> Res<NonZeroU64> {
    NonZeroU64::new(uint(v, what)?).ok_or(BodyError::Rule(what))
}

fn check_idempotency_key(k: &str) -> Res<()> {
    if (MIN_IDEMPOTENCY_KEY..=MAX_IDEMPOTENCY_KEY).contains(&k.len()) {
        Ok(())
    } else {
        Err(BodyError::Rule(
            "key 21 idempotency_key is not 16-128 bytes",
        ))
    }
}

impl Hello {
    fn check(&self) -> Res<()> {
        if self.pending_operations.len() > MAX_PENDING_OPERATIONS {
            return Err(BodyError::Rule(
                "key 21 lists more than 64 pending operations",
            ));
        }
        for op in &self.pending_operations {
            check_idempotency_key(&op.idempotency_key)?;
        }
        self.limits_offer.validate()
    }

    /// Encode the body.
    ///
    /// # Errors
    /// `Rule` when a field breaks a §3.10.1 bound (so the encoder never writes what the decoder refuses);
    /// `UnknownCriticalKey` when `critical_keys` names a key HELLO does not define.
    pub fn encode(&self) -> Result<Vec<u8>, BodyError> {
        self.check()?;
        let mut readiness = vec![
            (u(1), DValue::Bool(self.readiness.management_ready)),
            (u(2), DValue::Bool(self.readiness.data_ready)),
            (
                u(3),
                DValue::Array(
                    self.readiness
                        .roles
                        .iter()
                        .map(|r| {
                            DValue::Map(vec![(u(1), DValue::text(&r.role)), (u(2), u(r.state))])
                        })
                        .collect(),
                ),
            ),
        ];
        // RE-1: key 4 only when true, so a card without a role-assignment source sends the bytes it sent before the key
        if self.readiness.role_assignment {
            readiness.push((u(4), DValue::Bool(true)));
        }
        let readiness = DValue::Map(readiness);
        let ops = DValue::Array(
            self.pending_operations
                .iter()
                .map(|o| {
                    DValue::Map(vec![
                        (u(1), bytes(o.op_id.as_bytes())),
                        (u(2), DValue::text(&o.idempotency_key)),
                        (u(3), u(o.state)),
                    ])
                })
                .collect(),
        );
        let mut m = vec![
            (u(1), proto_value(self.proto_minor)),
            (u(2), bytes(&self.features_required.to_bytes())),
            (u(3), bytes(&self.features_supported.to_bytes())),
            (u(4), DValue::text(AUTHORITY_SCOPE)),
            (u(5), bytes(self.node_id.as_bytes())),
            (u(6), bytes(self.binding_id.as_bytes())),
            (u(7), bytes(self.console_id.as_bytes())),
            (u(8), u(self.binding_generation.get())),
            (u(9), u(self.credential_generation.get())),
            (u(10), u(self.delegation_revision)),
            (u(11), u(self.key_epoch)),
            (u(12), u(self.mode.code())),
            (u(13), u(self.development_epoch.get())),
            (
                u(14),
                DValue::Array(vec![
                    bytes(&self.process.boot_id),
                    u(self.process.start_counter),
                ]),
            ),
            (u(15), bytes(self.loaded_core.as_bytes())),
            (u(16), u(self.core_generation)),
            (u(17), u(self.journal_high_seq)),
            (u(18), bytes(&self.capabilities_digest)),
            (u(19), u(self.inventory_revision)),
            (u(20), readiness),
            (u(21), ops),
            (u(23), self.limits_offer.value()),
        ];
        if let Some(r) = &self.resume {
            m.push((
                u(22),
                DValue::Map(vec![
                    (u(1), bytes(r.last_session_id.as_bytes())),
                    (u(2), u(r.last_console_seq_acked)),
                ]),
            ));
        }
        if let Some(d) = self.desired_state_revision_seen {
            m.push((u(24), u(d)));
        }
        encode_body(m, &self.critical_keys, HELLO_LAST)
    }

    /// Decode a `HELLO` body.
    ///
    /// # Errors
    /// `Malformed` for bytes that are not one `nvstx-dcbor-v1` item; `UnknownCriticalKey` for a key 0 entry HELLO does
    /// not define; `UnknownKey` for key 0 or a non-uint key inside a nested map; `Rule` for a missing key, a wrong type or a
    /// broken bound.
    pub fn decode(bytes_in: &[u8]) -> Result<Hello, BodyError> {
        let value = decode_value(bytes_in)?;
        let b = body(&value, HELLO_LAST, "the HELLO body is not a map")?;
        let proto_minor = decode_proto(b.need(1, "key 1 proto is missing")?)?;
        let features_required = features(
            b.need(2, "key 2 features_required is missing")?,
            "key 2 features_required is not a 16-byte bstr",
        )?;
        let features_supported = features(
            b.need(3, "key 3 features_supported is missing")?,
            "key 3 features_supported is not a 16-byte bstr",
        )?;
        if text(
            b.need(4, "key 4 authority_scope is missing")?,
            "key 4 is not text",
        )? != AUTHORITY_SCOPE
        {
            return Err(BodyError::Rule("key 4 authority_scope is not \"node\""));
        }
        const NODE: &str = "key 5 node_id is not a 16-byte ID";
        let node_id = NodeId::from_bytes(id16(b.need(5, "key 5 node_id is missing")?, NODE)?)
            .map_err(|_| BodyError::Rule(NODE))?;
        const BIND: &str = "key 6 binding_id is not a 16-byte ID";
        let binding_id =
            ConsoleBindingId::from_bytes(id16(b.need(6, "key 6 binding_id is missing")?, BIND)?)
                .map_err(|_| BodyError::Rule(BIND))?;
        const CONS: &str = "key 7 console_id is not a 16-byte ID";
        let console_id =
            ConsoleId::from_bytes(id16(b.need(7, "key 7 console_id is missing")?, CONS)?)
                .map_err(|_| BodyError::Rule(CONS))?;
        let binding_generation = nonzero(
            b.need(8, "key 8 binding_generation is missing")?,
            "key 8 binding_generation is not a uint >= 1",
        )?;
        let credential_generation = nonzero(
            b.need(9, "key 9 credential_generation is missing")?,
            "key 9 credential_generation is not a uint >= 1",
        )?;
        let delegation_revision = uint(
            b.need(10, "key 10 delegation_revision is missing")?,
            "key 10 is not a uint",
        )?;
        let key_epoch = uint(
            b.need(11, "key 11 key_epoch is missing")?,
            "key 11 is not a uint",
        )?;
        let mode = ModeCode::from_code(uint(
            b.need(12, "key 12 mode is missing")?,
            "key 12 is not a uint",
        )?)
        .ok_or(BodyError::Rule("key 12 mode is not 0-4"))?;
        let development_epoch = nonzero(
            b.need(13, "key 13 development_epoch is missing")?,
            "key 13 development_epoch is not a uint >= 1",
        )?;
        let process = match array(
            b.need(14, "key 14 process is missing")?,
            "key 14 process is not an array",
        )? {
            [boot, counter] => ProcessInstance {
                boot_id: fixed::<16>(boot, "key 14 boot_id is not a 16-byte bstr")?,
                start_counter: uint(counter, "key 14 start_counter is not a uint")?,
            },
            _ => {
                return Err(BodyError::Rule(
                    "key 14 process is not [boot_id, start_counter]",
                ));
            }
        };
        let loaded_core = ArtifactDigest(fixed::<32>(
            b.need(15, "key 15 loaded_core is missing")?,
            "key 15 loaded_core is not a 32-byte digest",
        )?);
        let core_generation = uint(
            b.need(16, "key 16 core_generation is missing")?,
            "key 16 is not a uint",
        )?;
        let journal_high_seq = uint(
            b.need(17, "key 17 journal_high_seq is missing")?,
            "key 17 is not a uint",
        )?;
        let capabilities_digest = fixed::<32>(
            b.need(18, "key 18 capabilities_digest is missing")?,
            "key 18 capabilities_digest is not a 32-byte digest",
        )?;
        let inventory_revision = uint(
            b.need(19, "key 19 inventory_revision is missing")?,
            "key 19 is not a uint",
        )?;
        let readiness = decode_readiness(b.need(20, "key 20 readiness is missing")?)?;
        let pending_operations =
            decode_pending(b.need(21, "key 21 pending_operations is missing")?)?;
        let resume = b.get(22).map(decode_resume).transpose()?;
        let limits_offer = ChannelLimits::decode(
            b.need(23, "key 23 limits_offer is missing")?,
            "key 23 limits_offer is not a map",
        )?;
        let desired_state_revision_seen = b
            .get(24)
            .map(|v| uint(v, "key 24 desired_state_revision_seen is not a uint"))
            .transpose()?;
        Ok(Hello {
            proto_minor,
            features_required,
            features_supported,
            node_id,
            binding_id,
            console_id,
            binding_generation,
            credential_generation,
            delegation_revision,
            key_epoch,
            mode,
            development_epoch,
            process,
            loaded_core,
            core_generation,
            journal_high_seq,
            capabilities_digest,
            inventory_revision,
            readiness,
            pending_operations,
            resume,
            limits_offer,
            desired_state_revision_seen,
            critical_keys: b.critical,
        })
    }
}

fn decode_readiness(v: &DValue) -> Res<Readiness> {
    let e = nested_map(v, "key 20 readiness is not a map")?;
    let management_ready = boolean(
        need(e, 1, "key 20.1 management_ready is missing")?,
        "key 20.1 is not a bool",
    )?;
    let data_ready = boolean(
        need(e, 2, "key 20.2 data_ready is missing")?,
        "key 20.2 is not a bool",
    )?;
    let roles = array(
        need(e, 3, "key 20.3 roles is missing")?,
        "key 20.3 is not an array",
    )?
    .iter()
    .map(|r| {
        let re = nested_map(r, "a key 20.3 role is not a map")?;
        Ok(RoleReadiness {
            role: text(
                need(re, 1, "a role has no name")?,
                "a role name is not text",
            )?
            .to_owned(),
            state: uint(
                need(re, 2, "a role has no state")?,
                "a role state is not a uint",
            )?,
        })
    })
    .collect::<Res<Vec<_>>>()?;
    // RE-1: only an explicit `true` names a role-assignment source; absent (and anything else) is "no source"
    let role_assignment = matches!(field(e, 4), Some(DValue::Bool(true)));
    Ok(Readiness {
        management_ready,
        data_ready,
        roles,
        role_assignment,
    })
}

fn decode_pending(v: &DValue) -> Res<Vec<PendingOperation>> {
    let items = array(v, "key 21 pending_operations is not an array")?;
    // SEAM-23 INV-CON-41: the bound is checked before any entry is decoded.
    if items.len() > MAX_PENDING_OPERATIONS {
        return Err(BodyError::Rule(
            "key 21 lists more than 64 pending operations",
        ));
    }
    items
        .iter()
        .map(|o| {
            let e = nested_map(o, "a key 21 entry is not a map")?;
            const OP: &str = "key 21 op_id is not a 16-byte ID";
            let op_id =
                OperationId::from_bytes(id16(need(e, 1, "a key 21 entry has no op_id")?, OP)?)
                    .map_err(|_| BodyError::Rule(OP))?;
            let idempotency_key = text(
                need(e, 2, "a key 21 entry has no idempotency_key")?,
                "key 21 idempotency_key is not text",
            )?;
            check_idempotency_key(idempotency_key)?;
            Ok(PendingOperation {
                op_id,
                idempotency_key: idempotency_key.to_owned(),
                state: uint(
                    need(e, 3, "a key 21 entry has no state")?,
                    "key 21 state is not a uint",
                )?,
            })
        })
        .collect()
}

fn decode_resume(v: &DValue) -> Res<Resume> {
    let e = nested_map(v, "key 22 resume is not a map")?;
    const SID: &str = "key 22 last_session_id is not a 16-byte ID";
    let last_session_id =
        ChannelSessionId::from_bytes(id16(need(e, 1, "key 22 has no last_session_id")?, SID)?)
            .map_err(|_| BodyError::Rule(SID))?;
    let last_console_seq_acked = uint(
        need(e, 2, "key 22 has no last_console_seq_acked")?,
        "key 22.2 is not a uint",
    )?;
    Ok(Resume {
        last_session_id,
        last_console_seq_acked,
    })
}

/// The `HELLO_ACK` body (§3.10.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HelloAck {
    /// Key 1: `[1, proto_minor]`, the highest common minor.
    pub proto_minor: u64,
    /// Key 2: a bit the card does not know means `SESSION_ERROR(ERR_UNKNOWN_REQUIRED_CAPABILITY)` and close; see
    /// [`HelloAck::unknown_required`].
    pub features_required: FeatureSet,
    /// Key 3: must equal the binding.
    pub console_id: ConsoleId,
    /// Key 4.
    pub console_role: ConsoleRole,
    /// Key 5.
    pub session_id: ChannelSessionId,
    /// Key 6: an echo; a mismatch means the card closes with `CON_BINDING_STALE`.
    pub binding_generation: NonZeroU64,
    /// Key 7.
    pub credential_status: CredentialStatus,
    /// Key 8: the negotiated minima.
    pub limits: ChannelLimits,
    /// Key 9.
    pub heartbeat_ms: NonZeroU64,
    /// Key 10: fresh per session.
    pub renew_nonce: [u8; 32],
    /// Key 11: informational only, never used for authorization (INV-CON-42).
    pub console_time_ms: u64,
    /// Key 12 `features_enabled` (WP-D1-01 T6a; nv-stx3's ruling, 8 November 2026): the card's `features_supported`
    /// ∩ the console's own. Absent (an older console) means nothing beyond `features_required` is enabled.
    pub features_enabled: Option<FeatureSet>,
    /// Key 0: the critical keys, strictly ascending; empty means key 0 is absent.
    pub critical_keys: Vec<u64>,
}

impl HelloAck {
    /// The features this session may use: key 12, or `features_required` when it is absent.
    pub fn enabled(&self) -> FeatureSet {
        self.features_enabled.unwrap_or(self.features_required)
    }

    /// The required bits outside `known` (the card's supported set). Non-empty means the card must answer
    /// `SESSION_ERROR(ERR_UNKNOWN_REQUIRED_CAPABILITY)` and close, never strip the bits.
    // SEAM-23 INV-CON-41: an unknown required feature bit is rejected, never stripped.
    pub const fn unknown_required(&self, known: FeatureSet) -> FeatureSet {
        self.features_required.unknown_in(known)
    }

    /// Encode the body.
    ///
    /// # Errors
    /// `Rule` for limits outside §3.14.6; `UnknownCriticalKey` when `critical_keys` names a key HELLO_ACK does not
    /// define.
    pub fn encode(&self) -> Result<Vec<u8>, BodyError> {
        self.limits.validate()?;
        let mut m = vec![
            (u(1), proto_value(self.proto_minor)),
            (u(2), bytes(&self.features_required.to_bytes())),
            (u(3), bytes(self.console_id.as_bytes())),
            (u(4), u(self.console_role.code())),
            (u(5), bytes(self.session_id.as_bytes())),
            (u(6), u(self.binding_generation.get())),
            (u(7), u(self.credential_status.code())),
            (u(8), self.limits.value()),
            (u(9), u(self.heartbeat_ms.get())),
            (u(10), bytes(&self.renew_nonce)),
            (u(11), u(self.console_time_ms)),
        ];
        if let Some(f) = &self.features_enabled {
            m.push((u(12), bytes(&f.to_bytes())));
        }
        encode_body(m, &self.critical_keys, ACK_LAST)
    }

    /// Decode a `HELLO_ACK` body.
    ///
    /// # Errors
    /// As [`Hello::decode`].
    pub fn decode(bytes_in: &[u8]) -> Result<HelloAck, BodyError> {
        let value = decode_value(bytes_in)?;
        let b = body(&value, ACK_LAST, "the HELLO_ACK body is not a map")?;
        let proto_minor = decode_proto(b.need(1, "key 1 proto is missing")?)?;
        let features_required = features(
            b.need(2, "key 2 features_required is missing")?,
            "key 2 features_required is not a 16-byte bstr",
        )?;
        const CONS: &str = "key 3 console_id is not a 16-byte ID";
        let console_id =
            ConsoleId::from_bytes(id16(b.need(3, "key 3 console_id is missing")?, CONS)?)
                .map_err(|_| BodyError::Rule(CONS))?;
        let console_role = ConsoleRole::from_code(uint(
            b.need(4, "key 4 console_role is missing")?,
            "key 4 is not a uint",
        )?)
        .ok_or(BodyError::Rule("key 4 console_role is not 0 or 1"))?;
        const SID: &str = "key 5 session_id is not a 16-byte ID";
        let session_id =
            ChannelSessionId::from_bytes(id16(b.need(5, "key 5 session_id is missing")?, SID)?)
                .map_err(|_| BodyError::Rule(SID))?;
        let binding_generation = nonzero(
            b.need(6, "key 6 binding_generation is missing")?,
            "key 6 binding_generation is not a uint >= 1",
        )?;
        let credential_status = CredentialStatus::from_code(uint(
            b.need(7, "key 7 credential_status is missing")?,
            "key 7 is not a uint",
        )?)
        .ok_or(BodyError::Rule("key 7 credential_status is not 0-2"))?;
        let limits = ChannelLimits::decode(
            b.need(8, "key 8 limits is missing")?,
            "key 8 limits is not a map",
        )?;
        let heartbeat_ms = nonzero(
            b.need(9, "key 9 heartbeat_ms is missing")?,
            "key 9 heartbeat_ms is not a uint >= 1",
        )?;
        let renew_nonce = fixed::<32>(
            b.need(10, "key 10 renew_nonce is missing")?,
            "key 10 renew_nonce is not a 32-byte bstr",
        )?;
        let console_time_ms = uint(
            b.need(11, "key 11 console_time_ms is missing")?,
            "key 11 is not a uint",
        )?;
        let features_enabled = b
            .get(12)
            .map(|v| features(v, "key 12 features_enabled is not a 16-byte bstr"))
            .transpose()?;
        Ok(HelloAck {
            proto_minor,
            features_required,
            console_id,
            console_role,
            session_id,
            binding_generation,
            credential_status,
            limits,
            heartbeat_ms,
            renew_nonce,
            console_time_ms,
            features_enabled,
            critical_keys: b.critical,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_con_41_feature_bit_0_is_the_low_bit_of_the_last_byte() {
        let s = FeatureSet::EMPTY.with(feature::CHANNEL_CORE);
        assert_eq!(
            s.to_bytes(),
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        );
        let s = FeatureSet::EMPTY.with(127);
        assert_eq!(
            s.to_bytes(),
            [0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        let s = FeatureSet::EMPTY.with(feature::TRANSPORT_DIRECT);
        assert_eq!(
            s.to_bytes(),
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0]
        );
        assert_eq!(FeatureSet::EMPTY.with(128), FeatureSet::EMPTY);
        assert!(!FeatureSet::KNOWN_V1.contains(9));
        assert!(FeatureSet::KNOWN_V1.contains(feature::TRANSPORT_DIRECT));
    }

    #[test]
    fn ct_con_41_limits_negotiate_to_the_minimum_of_both_offers() {
        let mut a = ChannelLimits::HARD_CAP;
        a.card_streams = 2;
        let n = a.negotiate(&ChannelLimits::DEFAULT);
        assert_eq!(n.card_streams, 2);
        assert_eq!(n.max_frame_body, ChannelLimits::DEFAULT.max_frame_body);
        assert_eq!(n.session_window, ChannelLimits::DEFAULT.session_window);
        assert!(ChannelLimits::DEFAULT.validate().is_ok());
        assert!(ChannelLimits::HARD_CAP.validate().is_ok());
        let mut over = ChannelLimits::HARD_CAP;
        over.inline_body = over.inline_body.saturating_add(1);
        assert!(matches!(over.validate(), Err(BodyError::Rule(_))));
    }
}
