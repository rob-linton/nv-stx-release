//! PluginBinding `0x80` bodies v1 (SEAM-03 §3.6.11 R22, R23; `schemas/records/md/plugin-binding.v1.proto`; semantics
//! SEAM-16 §3.8, §3.7.3).
//!
//! - [`PluginBinding`] (`0x0318`, R22) is one binding generation. It is keyed by `(scope_id, binding_id,
//!   inv_u64(generation))` ([`crate::authority::PluginBindingKey`]).
//! - [`BindingSetHead`] (`0x0319`, R23) is the scope's binding-set head row: the same family, under the all-zero
//!   `binding_id` and generation 0 ([`crate::authority::PluginBindingKey::head`]). It holds SEAM-16's
//!   `BindingSetGeneration` for the scope; a scope with no head row is at generation 0, never bound.
//! - (S3.5 (b), the SEAM-03 owner's ruling of 18 November 2026) field 17 `output` ([`BindingOutput`]) names the
//!   binding's DestinationGrant; the value header requires `md.binding-output` (0x0008) exactly when it is present
//!   ([`super::binding_settings::check_output_caps`]), so a binding without it keeps its earlier bytes and header.
//!
//! Decoding goes through [`super::publication::decode_body`]: wire decode, the canonical re-encode check (R4), then
//! [`Body::check`]. Every value is explicit: a zero or unlisted code, a missing pin or a broken coupling is
//! `MD_VALUE_MALFORMED`, never a default (INV-MD-38). The binding names its own key, and a reader refuses a body stored
//! under another binding's key (R9's rule, [`crate::authority::Record::self_key`]).

use super::publication::{Body, bad, id, required_enum};
use crate::error::MdCodecError;
use nv_stx_types::id::{BindingId, BucketId, DestinationGrantId, InstallationId, PrincipalId};

/// `schema_id` of [`PluginBinding`] (§3.6.11).
pub const PLUGIN_BINDING_SCHEMA_ID: u16 = 0x0318;
/// `schema_id` of [`BindingSetHead`] (§3.6.11).
pub const BINDING_SET_HEAD_SCHEMA_ID: u16 = 0x0319;
/// `schema_version` of both bodies.
pub const PLUGIN_BINDING_SCHEMA_VERSION: u16 = 1;

/// At most this many subscriptions: one per subscribable hook (R22).
pub const MAX_SUBSCRIPTIONS: usize = 26;
/// The largest `deadline_ms` of a `sync` or `streaming` subscription (R22).
pub const MAX_DEADLINE_MS: u32 = 30_000;

/// SEAM-16 §3.8 `desired_state`, as a proto3 code (0 refused).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum DesiredState {
    Unspecified = 0,
    Enabled = 1,
    Disabled = 2,
}

/// SEAM-16 §3.8 `disable_mode`, as a proto3 code; present exactly with [`DesiredState::Disabled`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum DisableMode {
    Unspecified = 0,
    Drain = 1,
    Cancel = 2,
}

/// The SEAM-16 §3.7.3 binding states, as proto3 codes (0 refused).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum EffectiveState {
    Unspecified = 0,
    Pending = 1,
    Active = 2,
    Draining = 3,
    Cancelling = 4,
    Suspended = 5,
    Disabled = 6,
}

/// SEAM-16 `StateReason` of a suspended binding, as a proto3 code; present exactly with
/// [`EffectiveState::Suspended`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum StateReason {
    Unspecified = 0,
    ParentRevoked = 1,
    ProfileUnavailable = 2,
    RuntimeUnavailable = 3,
    FeedGap = 4,
    Restored = 5,
}

/// The SEAM-16 §3.9.1 declarable modes, as proto3 codes (0 refused).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, ::prost::Enumeration)]
#[repr(i32)]
pub enum HookMode {
    Unspecified = 0,
    Sync = 1,
    Streaming = 2,
    Async = 3,
    Job = 4,
    BestEffort = 5,
}

/// The modes each subscribable hook offers, from SEAM-16's `ext-hook-catalogue.v1.json`, as a bit set over
/// `1 << (mode - 1)`; index = hook code, 0 = not subscribable. `ct_md_04_plugin_binding_catalogue` holds it equal to
/// the catalogue file.
pub const HOOK_MODES: [u8; 28] = {
    const S: u8 = 1; // sync
    const ST: u8 = 1 << 1; // streaming
    const A: u8 = 1 << 2; // async
    const J: u8 = 1 << 3; // job
    const B: u8 = 1 << 4; // best-effort
    [
        0,     // 0: no hook
        S,     // 1 put.admit
        ST,    // 2 put.inspect
        S | A, // 3 multipart.initiated
        S | A, // 4 multipart.part-ready
        S | J, // 5 object.validate
        S,     // 6 object.pre-publish
        0,     // 7 object.commit-check: core only
        A,     // 8 object.committed
        S,     // 9 get.admit
        S,     // 10 get.prepare
        S | J, // 11 get.represent
        ST,    // 12 get.inspect
        A | B, // 13 get.completed
        A,     // 14 object.metadata-changed
        A,     // 15 object.acl-changed
        A,     // 16 object.deleted
        A,     // 17 object.retention-changed
        S,     // 18 mutation.admit
        A | B, // 19 upload.aborted
        B,     // 20 request.failed
        A,     // 21 job.cancelled
        A,     // 22 job.requested
        A,     // 23 schedule.tick
        S,     // 24 head.admit
        S,     // 25 list.admit
        A,     // 26 head.completed
        A,     // 27 list.completed
    ]
};

/// One hook subscription (SEAM-16 §3.8 `subscriptions[]`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct Subscription {
    /// A subscribable SEAM-16 §3.9 hook code.
    #[prost(uint32, tag = "1")]
    pub hook: u32,
    #[prost(enumeration = "HookMode", tag = "2")]
    pub mode: i32,
    /// A required gate never fails open (SEAM-16 INV-EXT-18).
    #[prost(bool, tag = "3")]
    pub required: bool,
    /// 1..=[`MAX_DEADLINE_MS`] for `sync` and `streaming`; 0 (absent) for every other mode.
    #[prost(uint32, tag = "4")]
    pub deadline_ms: u32,
}

impl Subscription {
    /// The subscription's mode.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for an unlisted or zero code.
    pub fn hook_mode(&self) -> Result<HookMode, MdCodecError> {
        match required_enum::<HookMode>(self.mode, "mode is not a listed mode")? {
            HookMode::Unspecified => Err(bad("mode is 0")),
            m => Ok(m),
        }
    }

    /// R22's rules for one subscription: a subscribable hook, a mode it offers, and `deadline_ms` in 1..=30000 for a
    /// timed mode and 0 otherwise (a route checks a request with this before any transaction).
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` naming the rule broken.
    pub fn check(&self) -> Result<(), MdCodecError> {
        let mode = self.hook_mode()?;
        let offered = usize::try_from(self.hook)
            .ok()
            .and_then(|h| HOOK_MODES.get(h))
            .copied()
            .unwrap_or(0);
        if offered == 0 {
            return Err(bad("hook is not a subscribable hook"));
        }
        // the `HOOK_MODES` bit of the mode, `1 << (mode - 1)`
        let bit: u8 = match mode {
            HookMode::Sync => 1,
            HookMode::Streaming => 1 << 1,
            HookMode::Async => 1 << 2,
            HookMode::Job => 1 << 3,
            HookMode::BestEffort => 1 << 4,
            HookMode::Unspecified => 0,
        };
        if offered & bit == 0 {
            return Err(bad("mode is not one the hook offers"));
        }
        let timed = matches!(mode, HookMode::Sync | HookMode::Streaming);
        match (timed, self.deadline_ms) {
            (true, 1..=MAX_DEADLINE_MS) | (false, 0) => Ok(()),
            (true, _) => Err(bad("deadline_ms is outside 1..=30000")),
            (false, _) => Err(bad("deadline_ms is set for an untimed mode")),
        }
    }
}

/// A binding's derived output (SEAM-16 §3.8 `output`; S3.5 (b)): the DestinationGrant its outputs publish under. Only
/// `destination_grant` is built; SEAM-16's `output.prefix` stays unbuilt (field 2 reserved, refused by R4).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct BindingOutput {
    /// `DestinationGrantId` (AUZ 0x00D8, SEAM-14 §3.16), exactly 16 non-zero bytes.
    #[prost(bytes = "vec", tag = "1")]
    pub destination_grant: Vec<u8>,
}

impl BindingOutput {
    /// The output of `grant`.
    #[must_use]
    pub fn of(grant: DestinationGrantId) -> Self {
        Self {
            destination_grant: grant.as_bytes().to_vec(),
        }
    }

    /// The destination grant.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` unless it is exactly 16 bytes, not all zero.
    pub fn grant(&self) -> Result<DestinationGrantId, MdCodecError> {
        DestinationGrantId::from_bytes(id16(
            &self.destination_grant,
            "output destination_grant is not 16 bytes",
        )?)
        .map_err(|_| bad("output destination_grant is all zero"))
    }
}

/// One binding generation, body v1 (`0x0318`, R22). `Debug` shows `settings` by its length only (tenant data).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
#[prost(skip_debug)]
pub struct PluginBinding {
    /// `BindingId`, 16 non-zero bytes, equal to the key's.
    #[prost(bytes = "vec", tag = "1")]
    pub binding_id: Vec<u8>,
    /// `BindingGeneration`, ≥ 1, equal to the key's.
    #[prost(uint64, tag = "2")]
    pub generation: u64,
    /// The bound bucket, 16 non-zero bytes, equal to the key's `scope_id`; required in v1 (R22: no namespace-level
    /// binding).
    #[prost(bytes = "vec", tag = "3")]
    pub bucket_id: Vec<u8>,
    /// The pinned tenant installation, 16 non-zero bytes.
    #[prost(bytes = "vec", tag = "4")]
    pub installation_id: Vec<u8>,
    #[prost(uint64, tag = "5")]
    pub installation_generation: u64,
    /// The pinned release (SEAM-19 artifact digest), exactly 32 bytes.
    #[prost(bytes = "vec", tag = "6")]
    pub release_digest: Vec<u8>,
    /// The pinned configuration schema, exactly 32 bytes.
    #[prost(bytes = "vec", tag = "7")]
    pub schema_digest: Vec<u8>,
    #[prost(enumeration = "DesiredState", tag = "8")]
    pub desired_state: i32,
    #[prost(enumeration = "DisableMode", tag = "9")]
    pub disable_mode: i32,
    #[prost(enumeration = "EffectiveState", tag = "10")]
    pub effective_state: i32,
    #[prost(enumeration = "StateReason", tag = "11")]
    pub reason: i32,
    /// 1..=[`MAX_SUBSCRIPTIONS`], strictly increasing `hook`.
    #[prost(message, repeated, tag = "12")]
    pub subscriptions: Vec<Subscription>,
    /// ≥ 1: the position in the owner-selected order.
    #[prost(uint32, tag = "13")]
    pub order: u32,
    /// (S3.5 (b), field 17) The binding's derived output, present exactly when the value header requires
    /// `md.binding-output`; absent: the binding publishes no derived output.
    #[prost(message, optional, tag = "17")]
    pub output: Option<BindingOutput>,
    /// (field 30) The PrincipalId of the verified session that created the binding: set once at create, carried
    /// unchanged to every later generation, present exactly when the value header requires `md.binding-created-by`;
    /// absent on a binding created before the field.
    #[prost(bytes = "vec", optional, tag = "30")]
    pub created_by: Option<Vec<u8>>,
    /// The binding's settings values (field 32, [`super::binding_settings`]): canonical JSON of one object, present
    /// exactly when the value header requires `md.binding-settings`; absent for a configless binding.
    #[prost(bytes = "vec", optional, tag = "32")]
    pub settings: Option<Vec<u8>>,
}

impl core::fmt::Debug for PluginBinding {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PluginBinding")
            .field("binding_id", &self.binding_id)
            .field("generation", &self.generation)
            .field("bucket_id", &self.bucket_id)
            .field("installation_id", &self.installation_id)
            .field("installation_generation", &self.installation_generation)
            .field("release_digest", &self.release_digest)
            .field("schema_digest", &self.schema_digest)
            .field("desired_state", &self.desired_state)
            .field("disable_mode", &self.disable_mode)
            .field("effective_state", &self.effective_state)
            .field("reason", &self.reason)
            .field("subscriptions", &self.subscriptions)
            .field("order", &self.order)
            .field("output", &self.output)
            .field("created_by", &self.created_by)
            // tenant data: the length only, never the values
            .field("settings_len", &self.settings.as_ref().map(Vec::len))
            .finish()
    }
}

impl PluginBinding {
    /// The capability codes this body's value header must name (SEAM-02 §3.12), ascending: `md.binding-settings`
    /// exactly when it carries settings, `md.binding-output` exactly when it carries an output; otherwise none.
    #[must_use]
    pub fn required_caps(&self) -> Vec<u16> {
        let mut caps = Vec::new();
        if self.settings.is_some() {
            caps.push(super::binding_settings::BINDING_SETTINGS_CAP);
        }
        // SEAM-03 INV-MD-39: S3.5 (b), md.binding-output travels with field 17, so a reader that predates the field
        // refuses the binding naming the capability it lacks; a binding without output keeps its earlier header
        if self.output.is_some() {
            caps.push(super::binding_settings::BINDING_OUTPUT_CAP);
        }
        // SEAM-03 INV-MD-39: md.binding-created-by travels with field 30, as md.binding-output with field 17
        if self.created_by.is_some() {
            caps.push(super::binding_settings::BINDING_CREATED_BY_CAP);
        }
        caps
    }

    /// (field 30) The principal that created the binding; `None` for a binding created before the field.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` when a present `created_by` is not a `PrincipalId`.
    pub fn creator(&self) -> Result<Option<PrincipalId>, MdCodecError> {
        self.created_by
            .as_deref()
            .map(|b| {
                PrincipalId::from_bytes(id16(b, "created_by is not 16 bytes")?)
                    .map_err(|_| bad("created_by is not a PrincipalId"))
            })
            .transpose()
    }

    /// The binding.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` when `binding_id` is not a `BindingId`.
    pub fn binding(&self) -> Result<BindingId, MdCodecError> {
        BindingId::from_bytes(id16(&self.binding_id, "binding_id is not 16 bytes")?)
            .map_err(|_| bad("binding_id is not a BindingId"))
    }

    /// The bound bucket.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` when `bucket_id` is absent (a namespace-level binding, refused in v1, R22) or is not a
    /// `BucketId`.
    pub fn bucket(&self) -> Result<BucketId, MdCodecError> {
        if self.bucket_id.is_empty() {
            return Err(bad(
                "bucket_id is absent: a namespace-level binding is refused in v1",
            ));
        }
        BucketId::from_bytes(id16(&self.bucket_id, "bucket_id is not 16 bytes")?)
            .map_err(|_| bad("bucket_id is not a BucketId"))
    }

    /// The pinned installation.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` when `installation_id` is not an `InstallationId`.
    pub fn installation(&self) -> Result<InstallationId, MdCodecError> {
        InstallationId::from_bytes(id16(
            &self.installation_id,
            "installation_id is not 16 bytes",
        )?)
        .map_err(|_| bad("installation_id is not an InstallationId"))
    }

    /// The pinned release digest.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` unless it is exactly 32 bytes.
    pub fn release(&self) -> Result<[u8; 32], MdCodecError> {
        self.release_digest
            .as_slice()
            .try_into()
            .map_err(|_| bad("release_digest is not 32 bytes"))
    }

    /// The desired state.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for an unlisted or zero code.
    pub fn desired(&self) -> Result<DesiredState, MdCodecError> {
        match required_enum::<DesiredState>(self.desired_state, "desired_state is not listed")? {
            DesiredState::Unspecified => Err(bad("desired_state is 0")),
            d => Ok(d),
        }
    }

    /// The effective state.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for an unlisted or zero code.
    pub fn effective(&self) -> Result<EffectiveState, MdCodecError> {
        match required_enum::<EffectiveState>(
            self.effective_state,
            "effective_state is not listed",
        )? {
            EffectiveState::Unspecified => Err(bad("effective_state is 0")),
            e => Ok(e),
        }
    }

    /// The subscription to `hook`, if any.
    #[must_use]
    pub fn subscription(&self, hook: u32) -> Option<&Subscription> {
        self.subscriptions.iter().find(|s| s.hook == hook)
    }

    fn check_states(&self) -> Result<(), MdCodecError> {
        let desired = self.desired()?;
        let mode = match self.disable_mode {
            0 => None,
            m => Some(required_enum::<DisableMode>(
                m,
                "disable_mode is not listed",
            )?),
        };
        let effective = self.effective()?;
        let reason = match self.reason {
            0 => None,
            r => Some(required_enum::<StateReason>(r, "reason is not listed")?),
        };
        // R22: disable_mode exactly with Disabled, reason exactly with Suspended
        match (desired, mode) {
            (DesiredState::Disabled, Some(DisableMode::Drain | DisableMode::Cancel))
            | (DesiredState::Enabled, None) => {}
            _ => return Err(bad("disable_mode disagrees with desired_state")),
        }
        if (effective == EffectiveState::Suspended) != reason.is_some() {
            return Err(bad("reason disagrees with effective_state"));
        }
        // R22 (#2685 L1, XO MAJOR): a Suspended binding the owner disabled keeps its suspension and reason (desired
        // Disabled with Drain), so a later enable still finds it suspended; only the host clears a suspension
        let ok = match effective {
            EffectiveState::Pending | EffectiveState::Active => desired == DesiredState::Enabled,
            EffectiveState::Suspended => {
                desired == DesiredState::Enabled || mode == Some(DisableMode::Drain)
            }
            EffectiveState::Draining => mode == Some(DisableMode::Drain),
            EffectiveState::Cancelling => mode == Some(DisableMode::Cancel),
            EffectiveState::Disabled => desired == DesiredState::Disabled,
            EffectiveState::Unspecified => false,
        };
        if ok {
            Ok(())
        } else {
            Err(bad("effective_state disagrees with desired_state"))
        }
    }
}

fn id16(b: &[u8], why: &'static str) -> Result<[u8; 16], MdCodecError> {
    b.try_into().map_err(|_| bad(why))
}

impl Body for PluginBinding {
    const SCHEMA_ID: u16 = PLUGIN_BINDING_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        // SEAM-03 INV-MD-38: every value explicit; never a default state, pin or subscription
        id(&self.binding_id, "binding_id is not a 16-byte non-zero id")?;
        self.binding()?;
        if self.generation == 0 {
            return Err(bad("generation is 0"));
        }
        // SEAM-03 INV-MD-38: bucket scope only in v1 (R22, MED-4 (a)); a namespace-level binding is refused
        self.bucket()?;
        id(&self.bucket_id, "bucket_id is not a 16-byte non-zero id")?;
        id(
            &self.installation_id,
            "installation_id is not a 16-byte non-zero id",
        )?;
        self.installation()?;
        if self.installation_generation == 0 {
            return Err(bad("installation_generation is 0"));
        }
        self.release()?;
        if self.schema_digest.len() != 32 {
            return Err(bad("schema_digest is not 32 bytes"));
        }
        self.check_states()?;
        if self.subscriptions.is_empty() || self.subscriptions.len() > MAX_SUBSCRIPTIONS {
            return Err(bad("subscriptions is not 1..=26 entries"));
        }
        let mut last = 0;
        for s in &self.subscriptions {
            if s.hook <= last {
                return Err(bad(
                    "subscriptions are not in strictly increasing hook order",
                ));
            }
            last = s.hook;
            s.check()?;
        }
        if self.order == 0 {
            return Err(bad("order is 0"));
        }
        if let Some(output) = &self.output {
            // SEAM-03 INV-MD-38: a present output names one DestinationGrantId, never an empty or zero default
            output.grant()?;
        }
        // SEAM-03 INV-MD-38: a present creator names one PrincipalId, never an empty or zero default
        self.creator()?;
        if let Some(settings) = &self.settings {
            // SEAM-03 INV-MD-38: a bounded canonical object under a schema that has settings (C2 rule 2)
            super::binding_settings::check_settings(settings, &self.schema_digest)?;
        }
        Ok(())
    }
}

/// The scope's binding-set head row, body v1 (`0x0319`, R23).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct BindingSetHead {
    /// SEAM-16 `BindingSetGeneration` of the scope, ≥ 1.
    #[prost(uint64, tag = "1")]
    pub binding_set_generation: u64,
}

impl Body for BindingSetHead {
    const SCHEMA_ID: u16 = BINDING_SET_HEAD_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        // SEAM-03 INV-MD-38: a stored head row is never generation 0 (0 is "no head row")
        if self.binding_set_generation == 0 {
            return Err(bad("binding_set_generation is 0"));
        }
        Ok(())
    }
}

/// The length of a [`BindingChanged`] v1 payload.
pub const BINDING_CHANGED_LEN: usize = 51;
/// The version byte of a [`BindingChanged`] v1 payload.
pub const BINDING_CHANGED_VERSION: u8 = 1;

/// The `data` of one `binding.changed` outbox event, v1 (SEAM-16 §3.18.4; emitted in the transaction of the PluginBinding
/// `0x80` write it describes). Fixed 51 bytes, big-endian: `version` (1), `bucket` (16), `binding` (16),
/// `binding_generation` (u64), `binding_set_generation` (u64), `desired_state` (u8, 1 Enabled or 2 Disabled),
/// `disable_mode` (u8: 0 with Enabled, 1 Drain or 2 Cancel with Disabled). Anything else is refused on both encode and
/// decode, so a writer never stores what a reader refuses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BindingChanged {
    pub bucket: BucketId,
    pub binding: BindingId,
    /// The binding's generation after the change, ≥ 1.
    pub binding_generation: u64,
    /// The bucket's `BindingSetGeneration` after the change, ≥ 1.
    pub binding_set_generation: u64,
    pub desired: DesiredState,
    pub disable_mode: DisableMode,
}

impl BindingChanged {
    fn check(&self) -> Result<(), MdCodecError> {
        // SEAM-03 INV-MD-38: every value explicit; generation 0 and an uncoupled disable mode are refused
        if self.binding_generation == 0 || self.binding_set_generation == 0 {
            return Err(bad("binding.changed generation is 0"));
        }
        match (self.desired, self.disable_mode) {
            (DesiredState::Enabled, DisableMode::Unspecified)
            | (DesiredState::Disabled, DisableMode::Drain | DisableMode::Cancel) => Ok(()),
            _ => Err(bad(
                "binding.changed desired_state and disable_mode do not pair",
            )),
        }
    }

    /// The v1 bytes.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for a generation of 0 or a desired state and disable mode that do not pair.
    pub fn encode(&self) -> Result<[u8; BINDING_CHANGED_LEN], MdCodecError> {
        self.check()?;
        let desired = match self.desired {
            DesiredState::Enabled => 1,
            DesiredState::Disabled => 2,
            DesiredState::Unspecified => return Err(bad("binding.changed desired_state is 0")),
        };
        let disable_mode = match self.disable_mode {
            DisableMode::Unspecified => 0,
            DisableMode::Drain => 1,
            DisableMode::Cancel => 2,
        };
        let mut v = Vec::with_capacity(BINDING_CHANGED_LEN);
        v.push(BINDING_CHANGED_VERSION);
        v.extend_from_slice(self.bucket.as_bytes());
        v.extend_from_slice(self.binding.as_bytes());
        v.extend_from_slice(&self.binding_generation.to_be_bytes());
        v.extend_from_slice(&self.binding_set_generation.to_be_bytes());
        v.extend_from_slice(&[desired, disable_mode]);
        v.try_into()
            .map_err(|_| bad("binding.changed payload is not 51 bytes"))
    }

    /// The payload `b` holds.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for any length but 51, another version, an all-zero ID, an unlisted code, or what
    /// [`Self::encode`] refuses.
    pub fn decode(b: &[u8]) -> Result<Self, MdCodecError> {
        if b.len() != BINDING_CHANGED_LEN {
            return Err(bad("binding.changed payload is not 51 bytes"));
        }
        // SEAM-03 INV-MD-38: untrusted bytes, read by checked field only
        let (&version, b) = b.split_first().ok_or_else(short)?;
        if version != BINDING_CHANGED_VERSION {
            return Err(bad("binding.changed payload version is not 1"));
        }
        let (bucket, b) = take::<16>(b)?;
        let (binding, b) = take::<16>(b)?;
        let (generation, b) = take::<8>(b)?;
        let (set_generation, b) = take::<8>(b)?;
        let ([desired, disable_mode], _) = take::<2>(b)?;
        let v = Self {
            bucket: BucketId::from_bytes(bucket)
                .map_err(|_| bad("binding.changed bucket is all zero"))?,
            binding: BindingId::from_bytes(binding)
                .map_err(|_| bad("binding.changed binding is all zero"))?,
            binding_generation: u64::from_be_bytes(generation),
            binding_set_generation: u64::from_be_bytes(set_generation),
            desired: match desired {
                1 => DesiredState::Enabled,
                2 => DesiredState::Disabled,
                _ => return Err(bad("binding.changed desired_state is not listed")),
            },
            disable_mode: match disable_mode {
                0 => DisableMode::Unspecified,
                1 => DisableMode::Drain,
                2 => DisableMode::Cancel,
                _ => return Err(bad("binding.changed disable_mode is not listed")),
            },
        };
        v.check()?;
        Ok(v)
    }
}

fn short() -> MdCodecError {
    bad("binding.changed payload is short")
}

/// The first `N` bytes of `b` and the rest; a shorter `b` is refused.
fn take<const N: usize>(b: &[u8]) -> Result<([u8; N], &[u8]), MdCodecError> {
    let (head, rest) = b.split_at_checked(N).ok_or_else(short)?;
    Ok((head.try_into().map_err(|_| short())?, rest))
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod binding_changed_tests {
    use super::*;

    fn sample() -> BindingChanged {
        BindingChanged {
            bucket: BucketId::from_bytes([0x11; 16]).unwrap(),
            binding: BindingId::from_bytes([0x22; 16]).unwrap(),
            binding_generation: 3,
            binding_set_generation: 0x0102_0304_0506_0708,
            desired: DesiredState::Disabled,
            disable_mode: DisableMode::Cancel,
        }
    }

    #[test]
    fn a_binding_changed_payload_round_trips_at_its_fixed_offsets() {
        let b = sample().encode().unwrap();
        assert_eq!(b[0], 1);
        assert_eq!(&b[1..17], &[0x11; 16]);
        assert_eq!(&b[17..33], &[0x22; 16]);
        assert_eq!(&b[33..41], &[0, 0, 0, 0, 0, 0, 0, 3]);
        assert_eq!(&b[41..49], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&b[49..], &[2, 2]);
        assert_eq!(BindingChanged::decode(&b).unwrap(), sample());
        let on = BindingChanged {
            desired: DesiredState::Enabled,
            disable_mode: DisableMode::Unspecified,
            ..sample()
        };
        assert_eq!(BindingChanged::decode(&on.encode().unwrap()).unwrap(), on);
    }

    #[test]
    fn a_malformed_binding_changed_payload_is_refused() {
        let good = sample().encode().unwrap();
        let refused = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut b = good.to_vec();
            f(&mut b);
            assert!(BindingChanged::decode(&b).is_err(), "{b:02x?}");
        };
        refused(&|b| {
            b.pop();
        });
        refused(&|b| b.push(0));
        refused(&|b| b[0] = 2);
        refused(&|b| b[1..17].fill(0));
        refused(&|b| b[17..33].fill(0));
        refused(&|b| b[33..41].fill(0));
        refused(&|b| b[41..49].fill(0));
        refused(&|b| b[49] = 0);
        refused(&|b| b[49] = 3);
        refused(&|b| b[50] = 3);
        // Disabled without a mode, Enabled with one
        refused(&|b| b[50] = 0);
        refused(&|b| b[49] = 1);
        for (desired, disable_mode) in [
            (DesiredState::Unspecified, DisableMode::Unspecified),
            (DesiredState::Enabled, DisableMode::Drain),
            (DesiredState::Disabled, DisableMode::Unspecified),
        ] {
            let v = BindingChanged {
                desired,
                disable_mode,
                ..sample()
            };
            assert!(v.encode().is_err(), "{v:?}");
        }
        let zero = BindingChanged {
            binding_generation: 0,
            ..sample()
        };
        assert!(zero.encode().is_err());
    }
}
