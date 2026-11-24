//! The host-journal `0x8032 InstallationRecord` payload, version 1 (SEAM-19 §3.17, §3.20 registry row `0x8032`;
//! INV-DEP-62's strict rules; SEAM-19 owner ruling Q4).
//!
//! The one encoder and decoder of the record. nv-stx-agent's installation store calls [`encode`] and [`decode`] for
//! record type [`RECORD_TYPE`]; nothing else reads the bytes. The payload is an `nvstx-dcbor-v1` map with uint keys
//! (SEAM-02 §3.16b, through `nv-stx-dcbor`), decoded strictly:
//!
//! | Key | Field | Rule |
//! |---|---|---|
//! | 1 | `installation_id` | bstr, 16 bytes: a SEAM-02 `InstallationId` (kind 0x0042), never all-zero |
//! | 2 | `instance` | tstr, an entry of the closed `HOSTABLE_PROVIDERS` list ([`HostedInstance`]), or (`payload_version` 3, 4 and 5 only) the literal [`PLUGIN_INSTANCE`] ([`Instance`]) |
//! | 3 | `artifact` | bstr, 32 bytes: the release's `ArtifactDigest` |
//! | 4 | `generation` | uint in 1..=[`MAX_GENERATION`] |
//! | 5 | `state` | uint, an [`InstallationState`] code 1..6 (6 `installed` a plugin record's only) |
//! | 6 | `dep_code` | tstr, a registered SEAM-20 code name, present if and only if the state is `failed` |
//! | 7 | `floor` | uint ≥ 1, the revocation floor, present if and only if the state is `revoked` (and required there in `payload_version` 4), or (`payload_version` 3) key 24 is `revoked`: the revoked record's floor, copied byte for byte |
//! | 8 | `desired` | `payload_version` 2 only, and there required: uint 2, desired state `disabled`; never in `payload_version` 3, where `removed` implies the desired state |
//! | 20 | `removed_by` | `payload_version` 3 only, and there required: bstr, 16 bytes, the public SEAM-02 `PrincipalId` that initiated the removal, never all-zero |
//! | 21 | `removal_key` | `payload_version` 3 only, and there required: tstr, the removal's `Idempotency-Key` header value as received (SEAM-17's bound, 16..=128 bytes; SEAM-20 §3.17's `[A-Za-z0-9._~-]`) |
//! | 22 | `release_files` | `payload_version` 3 only, and there required: exactly uint 1, [`RELEASE_KEPT`]: the release directory and active link are kept, their reclaim pending |
//! | 23 | `teardown` | `payload_version` 3 only, and there required: exactly uint 1 or 2, a [`Teardown`] code (1 drain, 2 cancel), the mode the removal was asked for |
//! | 24 | `prior_state` | `payload_version` 3 only, and there required: exactly uint 2, 3 or 5 ([`REMOVABLE_PRIOR`]: active with desired disabled, failed, revoked), the effective state read inside the removing transaction, equal to the audit details' `prior_state` |
//! | 25 | `reason` | `payload_version` 4 only, and there required: tstr, the revoke's reason as received ([`reason_ok`]: 1..=[`MAX_REASON_BYTES`] bytes of UTF-8 with no Unicode Cc or Cf character), never parsed |
//! | 26 | `settings` | `payload_version` 6 only, and there required: tstr, the installation's `system`-scope settings as canonical JSON text ([`Settings`]: an object, at most [`MAX_SETTINGS_BYTES`] bytes, sorted keys, no insignificant whitespace, integers only) |
//! | 27 | `settings_digest` | `payload_version` 6 only, and there required: bstr, 32 bytes, SHA-256 over key 26's UTF-8 bytes, recomputed on decode |
//! | 28 | `schema_digest` | `payload_version` 6 only, and there required: bstr, 32 bytes, the release descriptor's `schema_digest` the settings were validated against |
//!
//! Two choices are the narrowest fail-closed ones where the owner ruling states no rule: `generation` is bounded by
//! the helper's [`MAX_GENERATION`] (2^53 − 1, the generation `ActivateGeneration` carries) and is never 0, and `floor`
//! is present only in `revoked` (and in the removal of a revoked installation, version 3). `dep_code` keeps its name but accepts any registered SEAM-20 code (an `EXT_*` package
//! refusal as well as a `DEP_*` helper refusal; SEAM-16 owner ruling on key 6): a name
//! `nv_stx_errors::registry::lookup_name` does not find is refused.
//!
//! **Version 2** (S2.2 task 5b, the installation PATCH; code first, the SEAM-19 rows in the daily docs PR): the CDDL's
//! rule "a new field or state is payload_version 2". Key 5 `state` stays the effective state (states 1..5 only, in
//! both versions). Version 2 is version 1's map plus key 8 `desired`, the operator's desired state, and is written
//! only for desired `disabled` (code 2): desired `enabled` is key 8 absent, always version 1. So every record has one
//! encoding, and a journal that never disabled an installation holds no version-2 frame. The SEAM-19 owner pins the
//! two exact-shape rules: a version-1 frame with key 8 is [`RecordError::UnknownKey`] (as on a version-1-only reader),
//! and a version-2 frame without key 8, or with key 8 = 1 (enabled), is [`RecordError::DesiredShape`] (a second
//! encoding of a version-1 record), checked before any field rule. Key 8 with any other value but 2 is a
//! [`RecordError::Rule`] refusal. A version-1-only reader refuses a version-2 frame as [`RecordError::UnknownPayloadVersion`] before reading
//! a byte ([`decode_up_to`] with [`PAYLOAD_VERSION`]); the journal store then opens `ReadOnly`, never unclaimed.
//!
//! **Version 3** (S2.2 task 5d-a, `DELETE /v1/system/plugin-installations/{installation_id}`; code first, the shape
//! pinned by the SEAM-19 owner's ruling, the rows in the daily docs PR): the record of an installation's removal. It is
//! version 1's keys plus keys 20-24, the [`Removal`]: who removed it under which `Idempotency-Key` (so a replay after a
//! restart answers the first removal and nothing is removed twice), that the release files are kept with their reclaim
//! pending (the release directory and the active link stay in place until a later slice reclaims them), the teardown
//! mode asked for, and the state it was removed from (key 24). A revoked installation's removal keeps its key 7
//! `floor`, byte for byte, so the revocation floor survives the removal. It carries no key 8: `removed` implies the desired state, so a reader derives it (the API's
//! `desired_state: removed`) and never stores it, and [`InstallationRecord::desired`] of a removal record is always
//! [`DesiredState::Enabled`] (key 8 absent). Key 20 is only the initiator's public `PrincipalId` and key 21 only the
//! `Idempotency-Key` bytes as received (a key outside SEAM-17's bound is refused, never truncated); neither ever holds
//! a request body or a digest of one. The exact shape mirrors version 2's discipline:
//! - a version-1 or version-2 frame carrying any one of keys 20, 21, 22, 23 or 24 is [`RecordError::UnknownKey`] (as on
//!   an older reader);
//! - a version-3 frame without key 20, 21, 22, 23 or 24, whose key 5 is anything but 4 (`removed`), that carries key 8
//!   (any value), whose key 22 is anything but uint 1, whose key 23 is anything but uint 1 or 2 (0 included), whose key
//!   24 is anything but uint 2, 3 or 5 (`activating` and `removed` included), with key 7 while key 24 is not 5
//!   (`revoked`), or without key 7 while key 24 is 5, is [`RecordError::RemovalShape`], checked right after the key
//!   table and before every field rule;
//! - a value rule of keys 7, 20 and 21 (a floor of 0, a short or all-zero ID, a key outside the bound or the alphabet)
//!   is a [`RecordError::Rule`] refusal.
//!
//! Versions 1 and 2 are byte for byte unchanged: their state 4 still decodes (no producer writes it), and only a
//! record with a [`Removal`] is version 3. **Downgrade:** once any installation is removed the journal holds a
//! version-3 frame, which an older core refuses as [`RecordError::UnknownPayloadVersion`]`(3)` before reading a byte:
//! a reader of versions 1..2 ([`decode_up_to`] with [`PAYLOAD_VERSION_DESIRED`], the 5b/5c core) and a reader of
//! version 1 only ([`PAYLOAD_VERSION`], the core before 5b) alike. Its journal store then opens `ReadOnly`, never
//! unclaimed and never skipping the frame.
//!
//! **Version 4** (the revoke writer, `POST /v1/system/plugin-installations/{installation_id}/revoke`; code first, the
//! shape the SEAM-16 owner proposed and the SEAM-19 owner ruled, the rows in the SEAM-19 owner's docs PR): the record
//! of an installation's revoke, and only of it. It is version 1's keys plus key 25 `reason`, the operator's reason for
//! the revoke, stored exactly as received and never parsed. The revoke writer writes every `revoked` record as version
//! 4; a version-1 `revoked` frame (no reason) still decodes, with [`InstallationRecord::reason`] `None`, for robustness
//! only. The exact shape mirrors version 3's discipline:
//! - a version-1, version-2 or version-3 frame carrying key 25 is [`RecordError::UnknownKey`] (as on an older reader);
//! - a version-4 frame whose key 5 is anything but 5 (`revoked`), without key 7, without key 25, or carrying key 8 (any
//!   value) or any one of keys 20, 21, 22, 23 or 24 is [`RecordError::RevokedShape`], checked right after the key table
//!   and before every field rule (version 4 carries no key 8: `revoked` keeps no desired state);
//! - a value rule of keys 7 and 25 (a floor of 0 or not a uint, a reason that is not a tstr, is empty, longer than
//!   [`MAX_REASON_BYTES`] or holds a Cc or Cf character) is a [`RecordError::Rule`] refusal.
//!
//! The version-3 removal of a revoked installation is unchanged: it keeps key 7 and carries no key 25. **Downgrade:**
//! once any installation is revoked the journal holds a version-4 frame, which an older core refuses as
//! [`RecordError::UnknownPayloadVersion`]`(4)` before reading a byte (a reader of versions 1..3, 1..2 or 1 alike); its
//! journal store then opens `ReadOnly`, never unclaimed and never skipping the frame.
//!
//! **Version 5** (S2.7 3e "B1", a plugin package installed on a shipped node; code first, the shape ruled by nv-stx3,
//! SEAM-19 co-owner, 15 November 2026, the rows in the daily docs PR): the record of a plugin installation, and only of
//! it. It is version 2's map except that key 2 is the tstr literal [`PLUGIN_INSTANCE`] (`"plugin"`: no hosted instance;
//! the artifact is key 3's digest, the release) and key 5 is 6 `installed` (the release staged, never activated) or 3
//! `failed` (key 6 `dep_code` present exactly then); key 8 is refused (enable and disable live on the binding). The
//! exact shape, one encoding per record:
//! - a version-5 frame whose key 2 is not the tstr `"plugin"`, that carries key 8 (any value), or whose key 5 is 4
//!   (`removed`) or 5 (`revoked`, both written as versions 3 and 4) is [`RecordError::VersionShape`], checked right
//!   after the key table and before every field rule; keys 20..25 are [`RecordError::UnknownKey`] there;
//! - a plugin record never takes state 1 `activating` or 2 `active`, and a provider record never state 6, in any
//!   version: [`RecordError::PluginState`] (a record rule, [`InstallationRecord::validate`]);
//! - a plugin's removal is version 3 and its revoke version 4, with key 2 `"plugin"`; a plugin removal's key 24 is one
//!   of [`PLUGIN_REMOVABLE_PRIOR`] (6 `installed`, 3 `failed`, 5 `revoked`), a provider removal's one of
//!   [`REMOVABLE_PRIOR`] (prior 6 with a provider instance, or 2 with `"plugin"`, is [`RecordError::RemovalShape`]);
//! - versions 1 and 2 keep refusing `"plugin"` as an unknown instance ([`RecordError::Rule`]).
//!
//! **Downgrade:** an older core reading a plugin record refuses it, as an unknown instance (a version-3 or version-4
//! frame with key 2 `"plugin"`) or as [`RecordError::UnknownPayloadVersion`]`(5)` before reading a byte; its journal
//! store then opens `ReadOnly`, never unclaimed and never skipping the frame, until compaction drops it.
//!
//! **Version 6** (EX-D0-04 "configure", the storage half; the shape ruled by nv-stx, SEAM-19 owner, with nv-stx3, 24
//! November 2026, condition (1); the rows in the daily docs PR): a plugin installation's record carrying its
//! `system`-scope settings, and only that. It is exactly version 5's plugin record (key 2 `"plugin"`, key 5 6
//! `installed` or 3 `failed`, no key 8) plus keys 26 `settings`, 27 `settings_digest` and 28 `schema_digest`
//! ([`Settings`]; read with [`decode_with_settings`], written with [`encode_with_settings`]). A removal (version 3) and
//! a revoke (version 4) keep their own shapes and carry no settings.
//! - Canonical encoding of key 26: the record codec's own canonical form for text, a dCBOR tstr (definite length,
//!   shortest head: one encoding per text), holding the settings' canonical JSON text (RFC 8785 JCS for the PCFG lint
//!   subset: an object, keys sorted by code point, no insignificant whitespace, integers and strings only, no float),
//!   which is what nv-stx6's SEAM-16 condition (a) stores and what a provider's configuration offer would carry. A
//!   text that does not parse, is not an object, holds a non-integer number, or is not byte-equal to its own
//!   re-serialization is a [`RecordError::Rule`] refusal, as is one past [`MAX_SETTINGS_BYTES`].
//! - Key 27 is SHA-256 over key 26's content bytes (the UTF-8 bytes the dCBOR tstr carries after its head),
//!   recomputed on every decode: a mismatch is [`RecordError::SettingsDigest`].
//! - A version-6 frame without key 26, 27 or 28, or outside version 5's plugin shape, is [`RecordError::SettingsShape`],
//!   checked right after the key table and before every field rule; keys 20..25 there are [`RecordError::UnknownKey`].
//! - Keys 26, 27 and 28 in a version-1..5 frame are [`RecordError::UnknownKey`] (as on an older reader).
//!
//! **Downgrade:** a reader of versions up to 5 ([`decode_up_to`] with [`PAYLOAD_VERSION_PLUGIN`], the core before this
//! version) refuses a version-6 frame as [`RecordError::UnknownPayloadVersion`]`(6)` before reading a byte, so it never
//! reads the installation as configless and never runs it unconfigured; its journal store then opens `ReadOnly`, never
//! unclaimed and never skipping the frame. [`decode`] keeps returning the record alone (the settings checked, then left
//! out); [`decode_with_settings`] returns them too.
//!
//! **Unknown instance** (field row 43r3, 19 November 2026): a newer core's compiled `HOSTABLE_PROVIDERS` list can name
//! a provider an older core's lacks (`nvi-11-bmc`), so one such record made the older core's whole installation store
//! unreadable. A record whose key 2 is a tstr in the instance name grammar (`^[a-z0-9][a-z0-9-]{0,31}$`,
//! [`crate::provider_desired::is_instance_name`]), is not `"plugin"` and is not in the compiled list, and which passes
//! every other rule of its version (shape, key table, field and record rules, checked as for a provider record), is
//! [`RecordError::UnknownInstance`] from [`decode`] and [`Decoded::UnknownInstance`] from [`decode_classified`]: a reader
//! may skip it, and never hosts it (INV-DEP-62). Any other defect in the same record keeps its own refusal, and a name
//! outside the grammar, a non-tstr key 2, or `"plugin"` in versions 1 and 2 stays [`RecordError::Rule`].
//!
//! The golden vectors come from the independent reference `tools/fixture-ref/installation_record_ref.py`, never from
//! this codec (CT-DEP-76's method).

use nv_stx_dcbor::{DValue, DcborError, MAX_CAP};
use nv_stx_types::id::{InstallationId, PrincipalId};

use crate::helper::{HostedInstance, MAX_GENERATION};
use crate::provider_desired::is_instance_name;

/// Key 2's literal in a plugin installation's record (payload versions 3, 4 and 5 only): the record names no hosted
/// instance.
pub const PLUGIN_INSTANCE: &str = "plugin";

/// Key 2 of a record: the hosted provider instance an installation is keyed by, or (payload versions 3, 4 and 5 only)
/// [`PLUGIN_INSTANCE`], a plugin installation. A provider path reads only [`Instance::hosted`], so a plugin record is
/// never a provider's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Instance {
    /// An entry of the closed `HOSTABLE_PROVIDERS` list.
    Hosted(HostedInstance),
    /// A plugin installation: `"plugin"`.
    Plugin,
}

impl Instance {
    /// Key 2's text: the hosted instance's name, or `"plugin"`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Instance::Hosted(h) => h.as_str(),
            Instance::Plugin => PLUGIN_INSTANCE,
        }
    }

    /// The hosted provider instance, or `None` for a plugin installation.
    #[must_use]
    pub const fn hosted(self) -> Option<HostedInstance> {
        match self {
            Instance::Hosted(h) => Some(h),
            Instance::Plugin => None,
        }
    }

    /// Whether this is a plugin installation's record.
    #[must_use]
    pub const fn is_plugin(self) -> bool {
        matches!(self, Instance::Plugin)
    }

    /// Whether this is the hosted provider instance named `name` (never true for a plugin record).
    #[must_use]
    pub fn is_hosted(self, name: &str) -> bool {
        self.hosted().is_some_and(|h| h.as_str() == name)
    }
}

impl From<HostedInstance> for Instance {
    fn from(h: HostedInstance) -> Self {
        Instance::Hosted(h)
    }
}

/// The host-journal record type of this payload (SEAM-19 §3.20; critical, bit 15 set).
pub const RECORD_TYPE: u16 = 0x8032;
/// The payload version of a record whose desired state is `enabled` (key 8 absent; SEAM-19 §5).
pub const PAYLOAD_VERSION: u16 = 1;
/// The payload version of a record whose desired state is `disabled`, and only of it (module doc, "Version 2").
pub const PAYLOAD_VERSION_DESIRED: u16 = 2;
/// The payload version of a removal record (state `removed` with a [`Removal`]), and only of it (module doc,
/// "Version 3").
pub const PAYLOAD_VERSION_REMOVED: u16 = 3;
/// The payload version of a revoked record carrying its reason (key 25), and only of it (module doc, "Version 4").
pub const PAYLOAD_VERSION_REVOKED: u16 = 4;
/// The payload version of a plugin installation's `installed` or `failed` record, and only of it (module doc,
/// "Version 5").
pub const PAYLOAD_VERSION_PLUGIN: u16 = 5;
/// The payload version of a plugin installation's record carrying its settings (keys 26-28), and only of it (module
/// doc, "Version 6").
pub const PAYLOAD_VERSION_SETTINGS: u16 = 6;
/// The largest key 26 `settings` text, in bytes (nv-stx3's SEAM-18 bound, 24 November 2026: 16 KiB of canonical JSON).
pub const MAX_SETTINGS_BYTES: usize = 16 * 1024;

/// An installation's `system`-scope settings as version 6 stores them (keys 26-28; module doc, "Version 6"): the
/// canonical JSON text, its SHA-256 and the descriptor `schema_digest` it was validated against. Built only by
/// [`Settings::new`], which checks the canonical form and the bound, so a value of this type always encodes. Its
/// `Debug` shows the digests and the length, never the text (SEAM-17 INV-MGT-13: a value never reaches a log).
#[derive(Clone, PartialEq, Eq)]
pub struct Settings {
    json: String,
    digest: [u8; 32],
    schema_digest: [u8; 32],
}

impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settings")
            .field("len", &self.json.len())
            .field("digest", &hex32(&self.digest))
            .field("schema_digest", &hex32(&self.schema_digest))
            .finish()
    }
}

fn hex32(b: &[u8; 32]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// SHA-256 over `json`'s UTF-8 bytes: key 27 of the record whose key 26 is `json`.
#[must_use]
pub fn settings_digest(json: &str) -> [u8; 32] {
    crate::desired_config::sha256(json.as_bytes())
}

/// Whether `v` holds only what the canonical form admits: objects, arrays, strings, booleans and integers (the PCFG
/// lint subset; a float has no single JCS text this check could compare).
fn integers_only(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::Number(n) => n.is_i64() || n.is_u64(),
        serde_json::Value::Array(a) => a.iter().all(integers_only),
        serde_json::Value::Object(m) => m.values().all(integers_only),
        _ => true,
    }
}

impl Settings {
    /// The settings whose canonical JSON text is `json`, validated against the descriptor `schema_digest`.
    ///
    /// # Errors
    /// [`RecordError::Rule`] when `json` is longer than [`MAX_SETTINGS_BYTES`], does not parse, is not an object, holds
    /// a non-integer number or is not its own canonical serialization (module doc, "Version 6").
    pub fn new(json: String, schema_digest: [u8; 32]) -> Result<Self, RecordError> {
        // SEAM-19 INV-DEP-62: the settings are bounded, refused past the bound and never truncated
        if json.len() > MAX_SETTINGS_BYTES {
            return Err(RecordError::Rule("settings is longer than 16 KiB"));
        }
        let value: serde_json::Value =
            serde_json::from_str(&json).map_err(|_| RecordError::Rule("settings is not JSON"))?;
        if !value.is_object() || !integers_only(&value) {
            return Err(RecordError::Rule(
                "settings is not a JSON object of strings, booleans, integers, arrays and objects",
            ));
        }
        // SEAM-19 INV-DEP-62: one encoding per record: the text is its own canonical form (sorted keys, no whitespace)
        if serde_json::to_string(&value).ok().as_deref() != Some(json.as_str()) {
            return Err(RecordError::Rule("settings is not canonical JSON text"));
        }
        Ok(Self {
            digest: settings_digest(&json),
            json,
            schema_digest,
        })
    }

    /// The canonical JSON text (key 26).
    #[must_use]
    pub fn json(&self) -> &str {
        &self.json
    }

    /// SHA-256 over [`Settings::json`] (key 27).
    #[must_use]
    pub const fn digest(&self) -> [u8; 32] {
        self.digest
    }

    /// The descriptor `schema_digest` the settings were validated against (key 28).
    #[must_use]
    pub const fn schema_digest(&self) -> [u8; 32] {
        self.schema_digest
    }
}
/// Key 22's one value in version 3: the release files are kept, their reclaim pending.
pub const RELEASE_KEPT: u64 = 1;
/// The longest key 25 `reason`, in bytes of UTF-8.
pub const MAX_REASON_BYTES: usize = 256;

/// Whether `reason` is a valid key 25 (module doc, "Version 4"): 1..=[`MAX_REASON_BYTES`] bytes of UTF-8 with no
/// Unicode Cc (control) or Cf (format: bidi overrides and isolates, zero-width and other invisible characters)
/// character, the same rule SEAM-16 V12 sets on a plugin's error message, so the text displays as its bytes read.
#[must_use]
pub fn reason_ok(reason: &str) -> bool {
    (1..=MAX_REASON_BYTES).contains(&reason.len())
        && !reason.chars().any(|c| c.is_control() || is_format_char(c))
}

/// Unicode General_Category=Cf, all 170 code points in 21 ranges: the table of `nv-stx-package`'s V12 check
/// (`extension::is_format_char`, generated from Python `unicodedata`, Unicode 16.0.0), which this L1 crate cannot
/// import (nv-stx-package is L2); nv-stx-agent's tests hold the two equal over every `char`.
#[must_use]
pub fn is_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
    )
}

/// The teardown mode a removal was asked for (key 23; SEAM-17 §3.14.3 `?teardown=`). For an installation that is not
/// running both remove the same way; the mode is recorded as given.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Teardown {
    /// 1: drain, the default.
    #[default]
    Drain,
    /// 2: cancel.
    Cancel,
}

impl Teardown {
    /// The mode's code (key 23).
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Teardown::Drain => 1,
            Teardown::Cancel => 2,
        }
    }

    /// The mode for a code, or `None` outside the table (0 included).
    #[must_use]
    pub const fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(Teardown::Drain),
            2 => Some(Teardown::Cancel),
            _ => None,
        }
    }

    /// The mode's wire name (`drain`, `cancel`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Teardown::Drain => "drain",
            Teardown::Cancel => "cancel",
        }
    }
}

/// Who removed an installation, under which `Idempotency-Key` and teardown mode, from which state (keys 20, 21, 23 and
/// 24; version 3 only; key 22 is always [`RELEASE_KEPT`]). Never a request body, or a digest of one, in any field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Removal {
    /// Key 20: the initiator's public `PrincipalId`, never all-zero (SEAM-02 INV-DM-24).
    pub by: PrincipalId,
    /// Key 21: the `Idempotency-Key` header value as received, within SEAM-17's bound (16..=128 bytes,
    /// `nv_stx_mgmt_api::operation::{MIN,MAX}_IDEMPOTENCY_KEY_BYTES`, which this L1 crate cannot import: the agent's
    /// tests pin the two together) of SEAM-20 §3.17's `[A-Za-z0-9._~-]`. Refused past the bound, never truncated.
    pub key: String,
    /// Key 23.
    pub teardown: Teardown,
    /// Key 24: the effective state the installation was removed from, read inside the removing transaction (the
    /// `ext.installation.removed` details' field 3, the same code table as key 5). Only a removable state:
    /// [`InstallationState::Active`] (desired disabled), [`InstallationState::Failed`] or
    /// [`InstallationState::Revoked`] ([`REMOVABLE_PRIOR`]); for a plugin record [`InstallationState::Installed`],
    /// failed or revoked ([`PLUGIN_REMOVABLE_PRIOR`]).
    pub prior: InstallationState,
}

/// Key 24's closed set for a provider installation: the states the removal route removes from (active with desired
/// disabled, failed, revoked); never `activating`, `removed` or `installed`.
pub const REMOVABLE_PRIOR: [InstallationState; 3] = [
    InstallationState::Active,
    InstallationState::Failed,
    InstallationState::Revoked,
];

/// Key 24's closed set for a plugin installation (key 2 `"plugin"`; module doc, "Version 5"): installed, failed,
/// revoked; never `activating`, `active` or `removed`.
pub const PLUGIN_REMOVABLE_PRIOR: [InstallationState; 3] = [
    InstallationState::Installed,
    InstallationState::Failed,
    InstallationState::Revoked,
];

/// Key 24's closed set for a record of `instance`: [`PLUGIN_REMOVABLE_PRIOR`] for a plugin, else [`REMOVABLE_PRIOR`].
#[must_use]
pub const fn removable_prior(instance: Instance) -> &'static [InstallationState; 3] {
    if instance.is_plugin() {
        &PLUGIN_REMOVABLE_PRIOR
    } else {
        &REMOVABLE_PRIOR
    }
}

/// The operator's desired state of an installation (SEAM-17 §3.14.3 `desired_state`; key 8). The record's `state` is
/// the effective one, which follows the provider unit; this is only what was asked for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum DesiredState {
    /// 1: enabled, the default: key 8 absent, payload version 1. Code 1 is never written.
    #[default]
    Enabled,
    /// 2: disabled: key 8 = 2, payload version 2.
    Disabled,
}

impl DesiredState {
    /// The state's code (key 8 carries only [`DesiredState::Disabled`]'s).
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            DesiredState::Enabled => 1,
            DesiredState::Disabled => 2,
        }
    }

    /// The state's wire name (`enabled`, `disabled`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            DesiredState::Enabled => "enabled",
            DesiredState::Disabled => "disabled",
        }
    }
}

/// An installation's state with its payload code. The table is append-only and no code is 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InstallationState {
    /// 1: §3.17 step 1, journalled before `InstallRelease`.
    Activating,
    /// 2: §3.17 step 4, after `ActivateGeneration` switched the link.
    Active,
    /// 3: an explicit failure; carries `dep_code`.
    Failed,
    /// 4: the link is removed.
    Removed,
    /// 5: revoked; carries the revocation `floor` (SEAM-17 §3.13.1).
    Revoked,
    /// 6: a plugin installation's release staged, never activated (module doc, "Version 5"). Plugin records only.
    Installed,
}

impl InstallationState {
    /// Every state, in code order.
    pub const ALL: [InstallationState; 6] = [
        InstallationState::Activating,
        InstallationState::Active,
        InstallationState::Failed,
        InstallationState::Removed,
        InstallationState::Revoked,
        InstallationState::Installed,
    ];

    /// The state's code in the payload.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            InstallationState::Activating => 1,
            InstallationState::Active => 2,
            InstallationState::Failed => 3,
            InstallationState::Removed => 4,
            InstallationState::Revoked => 5,
            InstallationState::Installed => 6,
        }
    }

    /// The state for a payload code, or `None` for a code outside the table.
    #[must_use]
    pub fn from_code(code: u64) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|s| u64::from(s.code()) == code)
    }

    /// The state's name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            InstallationState::Activating => "activating",
            InstallationState::Active => "active",
            InstallationState::Failed => "failed",
            InstallationState::Removed => "removed",
            InstallationState::Revoked => "revoked",
            InstallationState::Installed => "installed",
        }
    }
}

/// The `0x8032` payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallationRecord {
    /// Key 1: never all-zero (SEAM-02 INV-DM-24).
    pub installation_id: InstallationId,
    /// Key 2: the hosted provider instance the installation is keyed by, or (versions 3, 4 and 5) a plugin's
    /// `"plugin"`.
    pub instance: Instance,
    /// Key 3: the release's `ArtifactDigest` bytes.
    pub artifact: [u8; 32],
    /// Key 4: in 1..=[`MAX_GENERATION`].
    pub generation: u64,
    /// Key 5.
    pub state: InstallationState,
    /// Key 6: a registered SEAM-20 code name, present if and only if `state` is [`InstallationState::Failed`].
    pub dep_code: Option<String>,
    /// Key 7: ≥ 1, present if and only if `state` is [`InstallationState::Revoked`], or the record is the removal of a
    /// revoked installation ([`Removal::prior`] revoked: the revoked record's floor, kept).
    pub floor: Option<u64>,
    /// Key 8 (payload version 2 only): the desired state; [`DesiredState::Enabled`] is key 8 absent. Always
    /// [`DesiredState::Enabled`] in a removal record (version 3 has no key 8: `removed` implies the desired state).
    pub desired: DesiredState,
    /// Keys 20-24 (payload version 3 only): present exactly in a removal record, whose `state` is
    /// [`InstallationState::Removed`].
    pub removal: Option<Removal>,
    /// Key 25 (payload version 4 only): the revoke's reason, as received ([`reason_ok`]). Present only in a `revoked`
    /// record, which carries it then as version 4; `None` in every other record, and in a version-1 `revoked` record
    /// (decoded for robustness only: the revoke writer always writes version 4).
    pub reason: Option<String>,
}

/// Why a payload is refused. The journal store treats every refusal of a critical record as `ReadOnly`
/// (SEAM-19 §3.20).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordError {
    /// The bytes are not one `nvstx-dcbor-v1` item (SEAM-02 §3.16b D1-D6), or an encoding would pass `MAX_CAP`.
    Malformed(DcborError),
    /// A top-level key other than uint 1..7 (version 1) or 1..8 (version 2).
    UnknownKey,
    /// A version-2 frame without key 8, or with key 8 = 1 (enabled): the second encoding of a version-1 record,
    /// refused before any field rule (module doc, "Version 2"). A refusal like every other: the journal store treats
    /// it as it treats [`RecordError::Malformed`].
    DesiredShape,
    /// A version-3 frame without key 20, 21, 22, 23 or 24, whose key 5 is anything but 4 (`removed`), with key 8, whose
    /// key 22 is not 1, key 23 not 1 or 2 or key 24 not 2, 3 or 5, or whose key 7 is present other than exactly with
    /// key 24 = 5: version 3 holds only a removal record, refused before any field rule (module doc, "Version 3").
    RemovalShape,
    /// A version-4 frame whose key 5 is anything but 5 (`revoked`), without key 7 or key 25, or with key 8 or any of
    /// keys 20 to 24: version 4 holds only a revoked record with its reason, refused before any field rule (module doc,
    /// "Version 4").
    RevokedShape,
    /// A version-5 frame whose key 2 is not the tstr `"plugin"`, with key 8, or whose key 5 is 4 or 5: version 5 holds
    /// only a plugin installation's `installed` or `failed` record, refused before any field rule (module doc,
    /// "Version 5").
    VersionShape,
    /// A plugin record in state 1 (`activating`) or 2 (`active`), or a provider record in state 6 (`installed`), in any
    /// version (module doc, "Version 5").
    PluginState,
    /// A version-6 frame without key 26, 27 or 28, or outside version 5's plugin shape: version 6 holds only a plugin
    /// installation's record with its settings, refused before any field rule (module doc, "Version 6").
    SettingsShape,
    /// A version-6 frame whose key 27 is not SHA-256 over key 26 (module doc, "Version 6").
    SettingsDigest,
    /// A `payload_version` the reader does not read: other than 1..=[`PAYLOAD_VERSION_SETTINGS`], or above the reader's
    /// maximum ([`decode_up_to`]).
    UnknownPayloadVersion(u16),
    /// A payload rule is broken; the text names it.
    Rule(&'static str),
    /// A record that is well formed in every rule but one: key 2 is a provider instance name
    /// (`^[a-z0-9][a-z0-9-]{0,31}$`, never `"plugin"`) this build's compiled `HOSTABLE_PROVIDERS` list lacks, as a newer
    /// core writes (module doc, "Unknown instance"). [`decode_classified`] returns the record as
    /// [`Decoded::UnknownInstance`]; [`decode`] refuses it with this.
    UnknownInstance,
}

impl RecordError {
    /// The class name the golden vectors use.
    #[must_use]
    pub fn class(&self) -> &'static str {
        match self {
            RecordError::Malformed(_) => "Malformed",
            RecordError::UnknownKey => "UnknownKey",
            RecordError::DesiredShape => "DesiredShape",
            RecordError::RemovalShape => "RemovalShape",
            RecordError::RevokedShape => "RevokedShape",
            RecordError::VersionShape => "VersionShape",
            RecordError::PluginState => "PluginState",
            RecordError::SettingsShape => "SettingsShape",
            RecordError::SettingsDigest => "SettingsDigest",
            RecordError::UnknownPayloadVersion(_) => "UnknownPayloadVersion",
            RecordError::Rule(_) => "Rule",
            RecordError::UnknownInstance => "UnknownInstance",
        }
    }
}

impl std::fmt::Display for RecordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RecordError::Malformed(e) => write!(f, "0x8032 payload: {e}"),
            RecordError::UnknownKey => write!(f, "0x8032 payload: unknown key"),
            RecordError::DesiredShape => write!(
                f,
                "0x8032 payload: `desired` (key 8) is valid only in payload_version 2 with value disabled"
            ),
            RecordError::RemovalShape => write!(
                f,
                "0x8032 payload: payload_version 3 holds only a removal record (key 5 = 4, keys 20 to 24 with key 22 = 1, key 23 = 1 or 2 and key 24 = 2, 3 or 5 (3, 5 or 6 for a plugin), key 7 exactly with key 24 = 5, no key 8)"
            ),
            RecordError::RevokedShape => write!(
                f,
                "0x8032 payload: payload_version 4 holds only a revoked record with its reason (key 5 = 5, keys 7 and 25, no key 8, no keys 20 to 24)"
            ),
            RecordError::VersionShape => write!(
                f,
                "0x8032 payload: payload_version 5 holds only a plugin installation record (key 2 = \"plugin\", key 5 = 6 or 3, no key 8)"
            ),
            RecordError::PluginState => write!(
                f,
                "0x8032 payload: a plugin record never takes state 1 or 2, and a provider record never state 6"
            ),
            RecordError::SettingsShape => write!(
                f,
                "0x8032 payload: payload_version 6 holds only a plugin installation record with its settings (version 5's shape plus keys 26, 27 and 28)"
            ),
            RecordError::SettingsDigest => write!(
                f,
                "0x8032 payload: settings_digest (key 27) is not the SHA-256 of settings (key 26)"
            ),
            RecordError::UnknownPayloadVersion(v) => {
                write!(f, "0x8032 payload: unknown payload_version {v}")
            }
            RecordError::Rule(r) => write!(f, "0x8032 payload: {r}"),
            RecordError::UnknownInstance => write!(
                f,
                "0x8032 payload: the instance is a provider this build does not host"
            ),
        }
    }
}

impl std::error::Error for RecordError {}

const K_INSTALLATION_ID: u64 = 1;
const K_INSTANCE: u64 = 2;
const K_ARTIFACT: u64 = 3;
const K_GENERATION: u64 = 4;
const K_STATE: u64 = 5;
const K_DEP_CODE: u64 = 6;
const K_FLOOR: u64 = 7;
const K_DESIRED: u64 = 8;
const K_REMOVED_BY: u64 = 20;
const K_REMOVAL_KEY: u64 = 21;
const K_RELEASE_FILES: u64 = 22;
const K_TEARDOWN: u64 = 23;
const K_PRIOR_STATE: u64 = 24;
const K_REASON: u64 = 25;
const K_SETTINGS: u64 = 26;
const K_SETTINGS_DIGEST: u64 = 27;
const K_SCHEMA_DIGEST: u64 = 28;

/// Decodes a `0x8032` payload of the given `payload_version`: [`decode_up_to`] with this build's newest version,
/// [`PAYLOAD_VERSION_SETTINGS`]. A version-6 record's settings are checked and left out ([`decode_with_settings`]
/// returns them).
///
/// # Errors
/// As [`decode_up_to`].
pub fn decode(bytes: &[u8], payload_version: u16) -> Result<InstallationRecord, RecordError> {
    decode_up_to(bytes, payload_version, PAYLOAD_VERSION_SETTINGS)
}

/// Decodes a `0x8032` payload as [`decode`] does, with the settings a version-6 record carries (`None` in every other
/// version; module doc, "Version 6").
///
/// # Errors
/// As [`decode_up_to`].
pub fn decode_with_settings(
    bytes: &[u8],
    payload_version: u16,
) -> Result<(InstallationRecord, Option<Settings>), RecordError> {
    match decode_inner(bytes, payload_version, PAYLOAD_VERSION_SETTINGS)? {
        (Decoded::Known(record), settings) => Ok((record, settings)),
        // SEAM-19 INV-DEP-62: a provider this build does not host is never decoded as one it does
        (Decoded::UnknownInstance(_), _) => Err(RecordError::UnknownInstance),
    }
}

/// The fields a reader may keep of a record whose one defect is a hosted instance this build does not host
/// ([`RecordError::UnknownInstance`]; module doc, "Unknown instance"). Never an [`InstallationRecord`]: nothing built
/// from it can name, start or activate a provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnknownInstanceRecord {
    /// Key 1.
    pub installation_id: InstallationId,
    /// Key 2: the name as stored, within the instance name grammar
    /// ([`crate::provider_desired::is_instance_name`]), never `"plugin"`.
    pub instance: String,
    /// Key 3: the release's `ArtifactDigest` bytes.
    pub artifact: [u8; 32],
    /// Key 4.
    pub generation: u64,
    /// Key 5.
    pub state: InstallationState,
    /// Key 7: the revocation floor a `revoked` record (or the version-3 removal of one) carries, kept so that a reader
    /// still applies it (SEAM-16 §3.3 RevocationFloor) to the releases this build can install.
    pub floor: Option<u64>,
    /// Key 24 of a version-3 removal record ([`Removal::prior`]): `Some(InstallationState::Revoked)` is the removal of
    /// a revoked installation, whose floor (key 7) survives the removal.
    pub prior: Option<InstallationState>,
}

/// A decoded `0x8032` payload: a record of this build, or one naming a provider it does not host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decoded {
    /// A record [`decode`] returns.
    Known(InstallationRecord),
    /// A record well formed in every rule whose key 2 names a provider instance this build's compiled list lacks.
    UnknownInstance(UnknownInstanceRecord),
}

/// Decodes a `0x8032` payload as [`decode`] does, except that a record whose only defect is a hosted instance outside
/// this build's compiled list is [`Decoded::UnknownInstance`] rather than [`RecordError::UnknownInstance`].
///
/// # Errors
/// As [`decode_up_to`], never [`RecordError::UnknownInstance`].
pub fn decode_classified(bytes: &[u8], payload_version: u16) -> Result<Decoded, RecordError> {
    decode_inner(bytes, payload_version, PAYLOAD_VERSION_SETTINGS).map(|(d, _)| d)
}

/// Whether `key` is in the top-level key table of `payload_version` (1..7; 1..8; 1..8 and 20..24; 1..8 and 20..25;
/// 1..8). Version 3's table keeps key 8 so that a version-3 frame carrying it is the shape refusal
/// ([`RecordError::RemovalShape`]), never an unknown key; version 4's keeps keys 8 and 20..24 so that a version-4 frame
/// carrying one is [`RecordError::RevokedShape`]; version 5's keeps key 8 so that it is [`RecordError::VersionShape`].
fn known_key(key: u64, payload_version: u16) -> bool {
    match payload_version {
        PAYLOAD_VERSION => (1..=K_FLOOR).contains(&key),
        PAYLOAD_VERSION_REMOVED => {
            (1..=K_DESIRED).contains(&key) || (K_REMOVED_BY..=K_PRIOR_STATE).contains(&key)
        }
        PAYLOAD_VERSION_REVOKED => {
            (1..=K_DESIRED).contains(&key) || (K_REMOVED_BY..=K_REASON).contains(&key)
        }
        // version 6 keeps key 8 so that a frame carrying it is SettingsShape (version 5's shape), never an unknown key
        PAYLOAD_VERSION_SETTINGS => {
            (1..=K_DESIRED).contains(&key) || (K_SETTINGS..=K_SCHEMA_DIGEST).contains(&key)
        }
        // versions 2 and 5
        _ => (1..=K_DESIRED).contains(&key),
    }
}

/// Whether a frame's key 2 is the tstr `"plugin"` (module doc, "Version 5").
fn names_plugin<'a>(field: impl Fn(u64) -> Option<&'a DValue>) -> bool {
    matches!(field(K_INSTANCE), Some(DValue::Text(t)) if t == PLUGIN_INSTANCE)
}

/// Whether a version-5 frame (its top-level `field`s) has the plugin record's exact shape (module doc, "Version 5"):
/// key 2 the tstr `"plugin"`, no key 8, and key 5 not 4 (`removed`) or 5 (`revoked`), which a plugin record writes as
/// versions 3 and 4. Key 5 = 1 or 2 is [`RecordError::PluginState`], an unknown code a [`RecordError::Rule`], both
/// after this.
fn v5_shape_ok<'a>(field: impl Fn(u64) -> Option<&'a DValue> + Copy) -> bool {
    let elsewhere = [InstallationState::Removed, InstallationState::Revoked];
    names_plugin(field)
        && field(K_DESIRED).is_none()
        && !matches!(field(K_STATE), Some(DValue::Uint(n)) if elsewhere.iter().any(|s| u64::from(s.code()) == *n))
}

/// Decodes a `0x8032` payload of the given `payload_version` as a reader of versions 1..=`max_version` does: the one
/// codec, with the version gate a build reads at. A reader of version 1 only (`max_version` [`PAYLOAD_VERSION`],
/// an older core) refuses a version-2 frame before reading a byte (module doc, "Version 2").
///
/// # Errors
/// [`RecordError::UnknownPayloadVersion`] before any byte is read; [`RecordError::Malformed`] when the bytes are not
/// `nvstx-dcbor-v1`; [`RecordError::UnknownKey`] for any top-level key outside the version's table (1..7; 1..8 in
/// version 2; 1..8 and 20..24 in version 3; 1..8 and 20..25 in version 4); [`RecordError::DesiredShape`] for a
/// version-2 frame without key 8 or with key 8 = 1; [`RecordError::RemovalShape`] for a version-3 frame outside the
/// removal shape ([`v3_shape_ok`]); [`RecordError::RevokedShape`] for a version-4 frame outside the revoked shape
/// ([`v4_shape_ok`]); [`RecordError::VersionShape`] for a version-5 frame outside the plugin shape ([`v5_shape_ok`]);
/// otherwise [`RecordError::Rule`] for the first field rule broken, or [`RecordError::PluginState`]
/// ([`InstallationRecord::validate`]); [`RecordError::UnknownInstance`] for a record that passes every one of those
/// but names a provider instance this build does not host.
pub fn decode_up_to(
    bytes: &[u8],
    payload_version: u16,
    max_version: u16,
) -> Result<InstallationRecord, RecordError> {
    match decode_inner(bytes, payload_version, max_version)? {
        (Decoded::Known(record), _) => Ok(record),
        // SEAM-19 INV-DEP-62: a provider this build does not host is never decoded as one it does
        (Decoded::UnknownInstance(_), _) => Err(RecordError::UnknownInstance),
    }
}

/// [`decode_up_to`]'s body, keeping an unknown-instance record's fields and a version-6 record's settings.
fn decode_inner(
    bytes: &[u8],
    payload_version: u16,
    max_version: u16,
) -> Result<(Decoded, Option<Settings>), RecordError> {
    // SEAM-19 INV-DEP-62: an unknown payload_version is a typed refusal, before any byte is parsed; a reader of up to
    // version 5 meeting a version-6 frame stops here, so it never reads a configured installation as configless
    if !(PAYLOAD_VERSION..=max_version.min(PAYLOAD_VERSION_SETTINGS)).contains(&payload_version) {
        return Err(RecordError::UnknownPayloadVersion(payload_version));
    }
    let value = nv_stx_dcbor::decode(bytes, MAX_CAP).map_err(RecordError::Malformed)?;
    let DValue::Map(entries) = value else {
        return Err(RecordError::Rule("the payload is not a map"));
    };
    // SEAM-19 INV-DEP-62: a key outside the version's table is refused, never skipped
    if entries
        .iter()
        .any(|(k, _)| !matches!(k, DValue::Uint(n) if known_key(*n, payload_version)))
    {
        return Err(RecordError::UnknownKey);
    }
    let field = |key: u64| {
        entries
            .iter()
            .find(|(k, _)| *k == DValue::Uint(key))
            .map(|(_, v)| v)
    };
    // SEAM-19 INV-DEP-62: one encoding per record (the SEAM-19 owner's rulings on 5d-a, version 2's discipline):
    // version 3 holds only a removal record, refused as RemovalShape outside its shape before any field rule
    if payload_version == PAYLOAD_VERSION_REMOVED && !v3_shape_ok(field) {
        return Err(RecordError::RemovalShape);
    }
    // SEAM-19 INV-DEP-62: one encoding per record (the SEAM-19 owner's ruling on the revoke's version 4): version 4
    // holds only a revoked record with its floor and reason, refused as RevokedShape outside it before any field rule
    if payload_version == PAYLOAD_VERSION_REVOKED && !v4_shape_ok(field) {
        return Err(RecordError::RevokedShape);
    }
    // SEAM-19 INV-DEP-62: one encoding per record (nv-stx3's ruling on the plugin record, 15 November 2026): version 5
    // holds only a plugin installation's installed or failed record, refused as VersionShape outside it before any
    // field rule
    if payload_version == PAYLOAD_VERSION_PLUGIN && !v5_shape_ok(field) {
        return Err(RecordError::VersionShape);
    }
    // SEAM-19 INV-DEP-62: one encoding per record (nv-stx's condition (1), 24 November 2026): version 6 is version 5's
    // plugin record plus keys 26, 27 and 28, all three or the frame is refused, before any field rule
    if payload_version == PAYLOAD_VERSION_SETTINGS
        && !(v5_shape_ok(field) && (K_SETTINGS..=K_SCHEMA_DIGEST).all(|k| field(k).is_some()))
    {
        return Err(RecordError::SettingsShape);
    }
    // SEAM-19 INV-DEP-62: one encoding per record (SEAM-19 owner ruling, S2.2 task 5b): desired enabled is written
    // only as version 1, so a version-2 frame without key 8, or with key 8 = 1 (enabled), is a second encoding of a
    // version-1 record, refused as DesiredShape before any field rule
    if payload_version == PAYLOAD_VERSION_DESIRED
        && matches!(field(K_DESIRED), None | Some(DValue::Uint(1)))
    {
        return Err(RecordError::DesiredShape);
    }
    let need = |key: u64, what: &'static str| field(key).ok_or(RecordError::Rule(what));
    // key 2's text when it names a provider this build does not host (module doc, "Unknown instance")
    let mut unknown: Option<String> = None;

    let record = InstallationRecord {
        // SEAM-19 INV-DEP-62: installation_id is an InstallationId, so an all-zero one is refused (SEAM-02 INV-DM-24)
        installation_id: InstallationId::from_bytes(fixed(
            need(K_INSTALLATION_ID, "installation_id is missing")?,
            "installation_id is not a 16-byte bstr",
        )?)
        .map_err(|_| RecordError::Rule("installation_id is all-zero, not an InstallationId"))?,
        instance: match need(K_INSTANCE, "instance is missing")? {
            // nv-stx3's ruling: "plugin" from version 3 on only; versions 1 and 2 keep refusing it as unknown below
            DValue::Text(t)
                if t == PLUGIN_INSTANCE && payload_version >= PAYLOAD_VERSION_REMOVED =>
            {
                Instance::Plugin
            }
            DValue::Text(t) => match t.parse::<HostedInstance>() {
                Ok(h) => Instance::Hosted(h),
                // SEAM-19 INV-DEP-62: a grammatical name outside the compiled list is kept unread, never hosted
                Err(_) if t != PLUGIN_INSTANCE && is_instance_name(t) => {
                    unknown = Some(t.clone());
                    Instance::Hosted(stand_in()?)
                }
                // SEAM-19 INV-DEP-62: the instance is an entry of the compiled hostable list, never free text or a path
                Err(_) => return Err(RecordError::Rule("instance is not a hostable provider")),
            },
            _ => return Err(RecordError::Rule("instance is not a tstr")),
        },
        artifact: fixed(
            need(K_ARTIFACT, "artifact is missing")?,
            "artifact is not a 32-byte bstr",
        )?,
        generation: uint(
            need(K_GENERATION, "generation is missing")?,
            "generation is not a uint",
        )?,
        state: InstallationState::from_code(uint(
            need(K_STATE, "state is missing")?,
            "state is not a uint",
        )?)
        .ok_or(RecordError::Rule("state is not a code of the state table"))?,
        dep_code: match field(K_DEP_CODE) {
            None => None,
            Some(DValue::Text(t)) => Some(t.clone()),
            Some(_) => return Err(RecordError::Rule("dep_code is not a tstr")),
        },
        floor: match field(K_FLOOR) {
            None => None,
            Some(v) => Some(uint(v, "floor is not a uint")?),
        },
        // SEAM-19 INV-DEP-62: one encoding per record: version 2 exactly when desired is disabled (key 8 = 2); a
        // version-1 frame never reaches here with key 8 (refused above as an unknown key), nor a version-3 frame
        // (refused above as RemovalShape), nor a version-2 frame without it (refused above as DesiredShape)
        desired: match field(K_DESIRED) {
            None if payload_version != PAYLOAD_VERSION_DESIRED => DesiredState::Enabled,
            None => return Err(RecordError::DesiredShape),
            Some(DValue::Uint(n)) if *n == u64::from(DesiredState::Disabled.code()) => {
                DesiredState::Disabled
            }
            Some(_) => {
                return Err(RecordError::Rule(
                    "desired is not 2 (disabled), the only value key 8 carries",
                ));
            }
        },
        // version 3 only (the key table refuses keys 20..24 elsewhere, and RemovalShape their absence in version 3)
        removal: if payload_version == PAYLOAD_VERSION_REMOVED {
            Some(removal(
                need(K_REMOVED_BY, "removed_by is missing")?,
                need(K_REMOVAL_KEY, "removal_key is missing")?,
                need(K_RELEASE_FILES, "release_files is missing")?,
                need(K_TEARDOWN, "teardown is missing")?,
                need(K_PRIOR_STATE, "prior_state is missing")?,
            )?)
        } else {
            None
        },
        // version 4 only (the key table refuses key 25 elsewhere, and RevokedShape its absence in version 4); the text
        // is kept exactly as stored, never parsed
        reason: match field(K_REASON) {
            None => None,
            Some(DValue::Text(t)) => Some(t.clone()),
            Some(_) => return Err(RecordError::Rule("reason is not a tstr")),
        },
    };
    record.validate()?;
    // version 6 only (the shape check above refused a version-6 frame without keys 26..28; the key table refuses them
    // elsewhere): the settings' rules after the record's own, key 27 recomputed from key 26
    let settings = match (
        field(K_SETTINGS),
        field(K_SETTINGS_DIGEST),
        field(K_SCHEMA_DIGEST),
    ) {
        (Some(s), Some(d), Some(sd)) => Some(settings_of(s, d, sd)?),
        _ => None,
    };
    // SEAM-19 INV-DEP-62: an unknown instance is reported only after every other rule passed, never as a record
    let decoded = match unknown {
        None => Decoded::Known(record),
        Some(instance) => Decoded::UnknownInstance(UnknownInstanceRecord {
            installation_id: record.installation_id,
            instance,
            artifact: record.artifact,
            generation: record.generation,
            state: record.state,
            floor: record.floor,
            prior: record.removal.as_ref().map(|m| m.prior),
        }),
    };
    Ok((decoded, settings))
}

/// Keys 26, 27 and 28 of a version-6 frame (module doc, "Version 6").
fn settings_of(
    settings: &DValue,
    digest: &DValue,
    schema: &DValue,
) -> Result<Settings, RecordError> {
    let DValue::Text(json) = settings else {
        return Err(RecordError::Rule("settings is not a tstr"));
    };
    let digest: [u8; 32] = fixed(digest, "settings_digest is not a 32-byte bstr")?;
    let schema: [u8; 32] = fixed(schema, "schema_digest is not a 32-byte bstr")?;
    let s = Settings::new(json.clone(), schema)?;
    // SEAM-19 INV-DEP-62: key 27 is recomputed from key 26, never trusted: a mismatch refuses the frame
    if s.digest() != digest {
        return Err(RecordError::SettingsDigest);
    }
    Ok(s)
}

/// Encodes `record` with `settings` (module doc, "Version 6"): [`encode`]'s bytes and version when `settings` is
/// `None`, else version 6, version 5's map plus keys 26, 27 and 28. Returns the frame's `payload_version` and the
/// payload.
///
/// # Errors
/// As [`encode`]; [`RecordError::SettingsShape`] for settings on a record version 6 cannot hold (not a plugin's, or
/// not `installed` or `failed`, or a removal or revoke).
pub fn encode_with_settings(
    record: &InstallationRecord,
    settings: Option<&Settings>,
) -> Result<(u16, Vec<u8>), RecordError> {
    let Some(s) = settings else {
        return Ok((record.payload_version(), encode(record)?));
    };
    // SEAM-19 INV-DEP-62: only version 5's plugin record takes settings; a removal or revoke keeps its own shape
    if record.payload_version() != PAYLOAD_VERSION_PLUGIN {
        return Err(RecordError::SettingsShape);
    }
    let base = encode(record)?;
    let DValue::Map(mut map) =
        nv_stx_dcbor::decode(&base, MAX_CAP).map_err(RecordError::Malformed)?
    else {
        return Err(RecordError::Rule("the payload is not a map"));
    };
    map.push((DValue::Uint(K_SETTINGS), DValue::Text(s.json.clone())));
    map.push((
        DValue::Uint(K_SETTINGS_DIGEST),
        DValue::Bytes(s.digest.to_vec()),
    ));
    map.push((
        DValue::Uint(K_SCHEMA_DIGEST),
        DValue::Bytes(s.schema_digest.to_vec()),
    ));
    let bytes = nv_stx_dcbor::encode(&DValue::Map(map)).map_err(RecordError::Malformed)?;
    // SEAM-19 INV-DEP-62: decode caps at MAX_CAP (the journal's payload_len bound), so encode never writes more
    if bytes.len() > MAX_CAP {
        return Err(RecordError::Malformed(DcborError::TooLarge));
    }
    Ok((PAYLOAD_VERSION_SETTINGS, bytes))
}

/// The hosted instance an unknown-instance record's rules are checked under: [`InstallationRecord::validate`] reads key
/// 2 only as "a provider, not a plugin", alike for every entry of the compiled list. It never leaves [`decode_inner`].
fn stand_in() -> Result<HostedInstance, RecordError> {
    crate::bootstrap::HOSTABLE_PROVIDERS
        .iter()
        .find_map(|i| i.parse().ok())
        .ok_or(RecordError::Rule("instance is not a hostable provider"))
}

/// Whether a version-4 frame (its top-level `field`s) has the revoked record's exact shape (module doc, "Version 4"):
/// key 5 = 5 (`revoked`); keys 7 and 25 present; no key 8 (`revoked` keeps no desired state) and none of keys 20..24.
/// Value rules of keys 7 and 25 are field rules, checked after this.
fn v4_shape_ok<'a>(field: impl Fn(u64) -> Option<&'a DValue>) -> bool {
    matches!(field(K_STATE), Some(DValue::Uint(n)) if *n == u64::from(InstallationState::Revoked.code()))
        && field(K_FLOOR).is_some()
        && field(K_REASON).is_some()
        && field(K_DESIRED).is_none()
        && (K_REMOVED_BY..=K_PRIOR_STATE).all(|k| field(k).is_none())
}

/// Whether a version-3 frame (its top-level `field`s) has the removal record's exact shape (module doc, "Version 3"):
/// keys 20 and 21 present; key 5 = 4 (`removed`); no key 8 (removed implies the desired state); key 22 = 1; key 23 = 1
/// or 2; key 24 one of [`REMOVABLE_PRIOR`]'s codes (2, 3, 5), or of [`PLUGIN_REMOVABLE_PRIOR`]'s (6, 3, 5) when key 2
/// is `"plugin"` (module doc, "Version 5"); and key 7 present exactly when key 24 is 5 (`revoked`: the revoked record's
/// floor is kept). Value rules of keys 7, 20 and 21 are field rules, checked after this.
fn v3_shape_ok<'a>(field: impl Fn(u64) -> Option<&'a DValue> + Copy) -> bool {
    let uint_is =
        |key: u64, ok: &dyn Fn(u64) -> bool| matches!(field(key), Some(DValue::Uint(n)) if ok(*n));
    let removable = if names_plugin(field) {
        &PLUGIN_REMOVABLE_PRIOR
    } else {
        &REMOVABLE_PRIOR
    };
    let prior = match field(K_PRIOR_STATE) {
        Some(DValue::Uint(n)) => removable
            .iter()
            .copied()
            .find(|s| u64::from(s.code()) == *n),
        _ => None,
    };
    let Some(prior) = prior else {
        return false;
    };
    field(K_REMOVED_BY).is_some()
        && field(K_REMOVAL_KEY).is_some()
        && uint_is(K_STATE, &|n| {
            n == u64::from(InstallationState::Removed.code())
        })
        && field(K_DESIRED).is_none()
        && uint_is(K_RELEASE_FILES, &|n| n == RELEASE_KEPT)
        && uint_is(K_TEARDOWN, &|n| Teardown::from_code(n).is_some())
        && field(K_FLOOR).is_some() == (prior == InstallationState::Revoked)
}

/// Keys 20..24 of a version-3 frame.
fn removal(
    by: &DValue,
    key: &DValue,
    release: &DValue,
    teardown: &DValue,
    prior: &DValue,
) -> Result<Removal, RecordError> {
    // SEAM-19 INV-DEP-62: key 22 has one value in version 3 (the release files kept, their reclaim pending); the shape
    // check refused every other value already, so this and the key 23 and key 24 lookups below are defence in depth
    if uint(release, "release_files is not a uint")? != RELEASE_KEPT {
        return Err(RecordError::Rule(
            "release_files is not 1 (kept, reclaim pending)",
        ));
    }
    Ok(Removal {
        // SEAM-02 INV-DM-24: an all-zero ID is no ID
        by: PrincipalId::from_bytes(fixed(by, "removed_by is not a 16-byte bstr")?)
            .map_err(|_| RecordError::Rule("removed_by is all-zero, not a PrincipalId"))?,
        key: match key {
            DValue::Text(t) => t.clone(),
            _ => return Err(RecordError::Rule("removal_key is not a tstr")),
        },
        teardown: Teardown::from_code(uint(teardown, "teardown is not a uint")?).ok_or(
            RecordError::Rule("teardown is not a code of the teardown table (1 drain, 2 cancel)"),
        )?,
        prior: InstallationState::from_code(uint(prior, "prior_state is not a uint")?).ok_or(
            RecordError::Rule("prior_state is not a code of the state table"),
        )?,
    })
}

/// Encodes a record as the bytes of its [`InstallationRecord::payload_version`] (the frame's `payload_version`).
///
/// # Errors
/// [`RecordError::Rule`] when the record breaks a payload rule, so the codec never writes a payload [`decode`]
/// refuses (INV-DEP-62); [`RecordError::Malformed`] when the bytes would pass `MAX_CAP`.
pub fn encode(record: &InstallationRecord) -> Result<Vec<u8>, RecordError> {
    // SEAM-19 INV-DEP-62: encode refuses every record decode would refuse
    record.validate()?;
    let mut map = vec![
        (
            DValue::Uint(K_INSTALLATION_ID),
            DValue::Bytes(record.installation_id.as_bytes().to_vec()),
        ),
        (
            DValue::Uint(K_INSTANCE),
            DValue::Text(record.instance.as_str().to_owned()),
        ),
        (
            DValue::Uint(K_ARTIFACT),
            DValue::Bytes(record.artifact.to_vec()),
        ),
        (DValue::Uint(K_GENERATION), DValue::Uint(record.generation)),
        (
            DValue::Uint(K_STATE),
            DValue::Uint(u64::from(record.state.code())),
        ),
    ];
    if let Some(code) = &record.dep_code {
        map.push((DValue::Uint(K_DEP_CODE), DValue::Text(code.clone())));
    }
    if let Some(floor) = record.floor {
        map.push((DValue::Uint(K_FLOOR), DValue::Uint(floor)));
    }
    // version 3 never carries key 8 (validate refuses a removal with desired disabled; this guard keeps the encoder
    // from ever writing it there)
    if record.desired == DesiredState::Disabled && record.removal.is_none() {
        map.push((
            DValue::Uint(K_DESIRED),
            DValue::Uint(u64::from(DesiredState::Disabled.code())),
        ));
    }
    if let Some(r) = &record.removal {
        map.push((
            DValue::Uint(K_REMOVED_BY),
            DValue::Bytes(r.by.as_bytes().to_vec()),
        ));
        map.push((DValue::Uint(K_REMOVAL_KEY), DValue::Text(r.key.clone())));
        map.push((DValue::Uint(K_RELEASE_FILES), DValue::Uint(RELEASE_KEPT)));
        map.push((
            DValue::Uint(K_TEARDOWN),
            DValue::Uint(u64::from(r.teardown.code())),
        ));
        map.push((
            DValue::Uint(K_PRIOR_STATE),
            DValue::Uint(u64::from(r.prior.code())),
        ));
    }
    // version 4 only (validate refuses a reason outside a revoked record without a removal or a desired state)
    if let Some(reason) = &record.reason {
        map.push((DValue::Uint(K_REASON), DValue::Text(reason.clone())));
    }
    let bytes = nv_stx_dcbor::encode(&DValue::Map(map)).map_err(RecordError::Malformed)?;
    // SEAM-19 INV-DEP-62: decode caps at MAX_CAP (the journal's payload_len bound), so encode never writes more
    if bytes.len() > MAX_CAP {
        return Err(RecordError::Malformed(DcborError::TooLarge));
    }
    Ok(bytes)
}

impl InstallationRecord {
    /// The frame `payload_version` this record is written and read under: [`PAYLOAD_VERSION_REMOVED`] for a removal
    /// record (module doc, "Version 3"), else [`PAYLOAD_VERSION_REVOKED`] for a record carrying a reason (module doc,
    /// "Version 4"), else [`PAYLOAD_VERSION_PLUGIN`] for any other plugin record (module doc, "Version 5"), else
    /// [`PAYLOAD_VERSION_DESIRED`] for desired [`DesiredState::Disabled`], [`PAYLOAD_VERSION`] otherwise (module doc,
    /// "Version 2").
    #[must_use]
    pub fn payload_version(&self) -> u16 {
        match (&self.removal, &self.reason, self.instance, self.desired) {
            (Some(_), _, _, _) => PAYLOAD_VERSION_REMOVED,
            (None, Some(_), _, _) => PAYLOAD_VERSION_REVOKED,
            (None, None, Instance::Plugin, _) => PAYLOAD_VERSION_PLUGIN,
            (None, None, Instance::Hosted(_), DesiredState::Disabled) => PAYLOAD_VERSION_DESIRED,
            (None, None, Instance::Hosted(_), DesiredState::Enabled) => PAYLOAD_VERSION,
        }
    }

    /// The rules the types cannot hold: a plugin record's states and the provider record's (module doc, "Version 5"),
    /// the generation range, `dep_code` presence and registration, `floor` presence and range, and a removal only in
    /// state `removed`, with no desired state, a removable prior state and a key within the bound.
    ///
    /// # Errors
    /// [`RecordError::PluginState`] for a plugin record in state 1 or 2, or a provider record in state 6; otherwise
    /// [`RecordError::Rule`] for the first rule broken.
    pub fn validate(&self) -> Result<(), RecordError> {
        // SEAM-19 INV-DEP-62: a plugin is never activating or active, and only a plugin is installed, in any version
        // (nv-stx3's ruling, 15 November 2026)
        let plugin = self.instance.is_plugin();
        if matches!(
            (plugin, self.state),
            (
                true,
                InstallationState::Activating | InstallationState::Active
            ) | (false, InstallationState::Installed)
        ) {
            return Err(RecordError::PluginState);
        }
        // SEAM-19 INV-DEP-62: one encoding per plugin record: no key 8 (enable and disable live on the binding), its
        // removal is the version-3 record and its revoke the version-4 record (version 5 holds neither state)
        if plugin {
            if self.desired != DesiredState::Enabled {
                return Err(RecordError::Rule(
                    "a plugin record carries no desired state (key 8)",
                ));
            }
            if self.state == InstallationState::Removed && self.removal.is_none() {
                return Err(RecordError::Rule(
                    "a plugin record in state removed is a version-3 removal",
                ));
            }
            if self.state == InstallationState::Revoked && self.reason.is_none() {
                return Err(RecordError::Rule(
                    "a plugin record in state revoked carries its reason (version 4)",
                ));
            }
        }
        // SEAM-19 INV-DEP-62: generation is in 1..=2^53-1, the helper's ActivateGeneration bound (narrowest choice)
        if !(1..=MAX_GENERATION).contains(&self.generation) {
            return Err(RecordError::Rule("generation is not in 1..2^53-1"));
        }
        // SEAM-19 INV-DEP-62: dep_code is present iff the state is failed, and names a registered SEAM-20 code
        match (&self.dep_code, self.state == InstallationState::Failed) {
            (None, true) => return Err(RecordError::Rule("a failed state needs a dep_code")),
            (Some(_), false) => {
                return Err(RecordError::Rule(
                    "dep_code is present in a state that is not failed",
                ));
            }
            (Some(code), true) if nv_stx_errors::registry::lookup_name(code).is_none() => {
                return Err(RecordError::Rule(
                    "dep_code is not a registered SEAM-20 code",
                ));
            }
            _ => {}
        }
        // SEAM-19 INV-DEP-62: floor is present iff the state is revoked (narrowest choice) or the record removes a
        // revoked installation (the SEAM-19 owner's ruling: the revoked record's floor is kept), and is >= 1
        let floored = self.state == InstallationState::Revoked
            || self
                .removal
                .as_ref()
                .is_some_and(|r| r.prior == InstallationState::Revoked);
        match (self.floor, floored) {
            (None, true) => {
                return Err(RecordError::Rule(
                    "a revoked state, or the removal of one, needs a floor",
                ));
            }
            (Some(_), false) => {
                return Err(RecordError::Rule(
                    "floor is present in a state that is not revoked",
                ));
            }
            (Some(0), true) => return Err(RecordError::Rule("floor is 0")),
            _ => {}
        }
        // SEAM-19 INV-DEP-62: a reason (version 4) is only ever the record of state revoked, with no removal and no
        // desired state (version 4 has no key 8 and no keys 20..24), and is 1..256 bytes with no Cc or Cf character
        match &self.reason {
            Some(_) if self.state != InstallationState::Revoked => {
                return Err(RecordError::Rule(
                    "a reason is present in a state that is not revoked",
                ));
            }
            Some(_) if self.removal.is_some() => {
                return Err(RecordError::Rule("a removal carries no reason (key 25)"));
            }
            Some(_) if self.desired != DesiredState::Enabled => {
                return Err(RecordError::Rule(
                    "a revoked record with a reason carries no desired state (key 8)",
                ));
            }
            Some(r) if !reason_ok(r) => {
                return Err(RecordError::Rule(
                    "reason is not 1..256 bytes of UTF-8 without a Cc or Cf character",
                ));
            }
            _ => {}
        }
        // SEAM-19 INV-DEP-62: a removal (version 3) is only ever the record of state removed, carries no desired state
        // (removed implies it: version 3 has no key 8), comes from a removable state (key 24), and its key is within
        // the bound SEAM-17 sets on SEAM-20's alphabet (refused past it, never truncated)
        match &self.removal {
            Some(_) if self.state != InstallationState::Removed => Err(RecordError::Rule(
                "a removal is present in a state that is not removed",
            )),
            Some(_) if self.desired != DesiredState::Enabled => Err(RecordError::Rule(
                "a removal carries no desired state (key 8): removed implies it",
            )),
            Some(r) if !removable_prior(self.instance).contains(&r.prior) => {
                Err(RecordError::Rule(
                    "prior_state is not a removable state (active, failed or revoked; a plugin's installed, failed or revoked)",
                ))
            }
            Some(r) if !key_ok(&r.key) => Err(RecordError::Rule(
                "removal_key is not 16..128 bytes of [A-Za-z0-9._~-]",
            )),
            _ => Ok(()),
        }
    }
}

/// SEAM-20 §3.17's `Idempotency-Key` form within SEAM-17's bound: 16..=128 bytes of `[A-Za-z0-9._~-]`.
fn key_ok(k: &str) -> bool {
    (16..=128).contains(&k.len())
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'-'))
}

fn fixed<const N: usize>(v: &DValue, what: &'static str) -> Result<[u8; N], RecordError> {
    match v {
        DValue::Bytes(b) => <[u8; N]>::try_from(b.as_slice()).map_err(|_| RecordError::Rule(what)),
        _ => Err(RecordError::Rule(what)),
    }
}

fn uint(v: &DValue, what: &'static str) -> Result<u64, RecordError> {
    match v {
        DValue::Uint(n) => Ok(*n),
        _ => Err(RecordError::Rule(what)),
    }
}
