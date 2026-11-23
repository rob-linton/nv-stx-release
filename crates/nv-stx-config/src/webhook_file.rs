//! The storage service's webhook files (CP-001 / S4.23 T2 (b) P1; operator and XO ruling: webhook CA and key delivery
//! is a product route) and the host-journal type `0x0045` `WebhookFileDelivery` payload, version 1 (XO grant, 23
//! November 2026: NON-critical, the fold keeps the last record per (name, kind); SEAM-19 §3.20 registry row owed to the
//! docs PR). Host-journal type `0x0045` is a record type; it is not SEAM-02 ID kind `0x0045` (`JobId`), a separate
//! number space.
//!
//! One definition for every party: the agent's route checks a name and a kind here, journals the record, stages the
//! content and asks the helper's `install_webhook_file`; the helper finds the record at the request's `journal_seq`,
//! checks the staged file against it and writes `<name>.key` or `<name>-ca.pem` ([`WebhookFileKind::file_name`])
//! directly in [`WEBHOOK_DIR`].
//!
//! - **Name** ([`name_ok`]): a `[webhook_egress]` destination name, `[a-z0-9][a-z0-9._-]{0,63}`: storage's
//!   `WebhookDestination::new` refuses every other name. It never holds `/` or a NUL and never starts with `.`.
//! - **Kinds**: the two files storage's `[webhook_egress]` reads: a destination's signing key (`key_file`) and the
//!   trust anchors (`webhook_trust_anchors`). Nothing else is a webhook file.
//! - **Bounds**: a key is [`KEY_MIN`]..=[`KEY_MAX`] bytes (the signer's range); trust anchors at most
//!   [`MAX_ANCHOR_BYTES`] (storage's `MAX_ANCHOR_FILE`).
//!
//! The payload is an `nvstx-dcbor-v1` map with uint keys (SEAM-02 §3.16b), decoded strictly:
//!
//! | Key | Field | Rule |
//! |---|---|---|
//! | 1 | `name` | tstr, [`name_ok`] |
//! | 2 | `kind` | uint, 1 key, 2 trust_anchor |
//! | 3 | `sha256` | bstr, 32 bytes: the content's SHA-256 |
//! | 4 | `bytes` | uint, the content's length, within the kind's bounds |
//!
//! Every key is required. An unknown key, a missing key, a wrong type, a value outside its rule and an unknown
//! `payload_version` are typed refusals, and [`encode`] refuses what [`decode`] refuses. The content itself is never in
//! the record. A new field or rule is `payload_version` 2.

use nv_stx_dcbor::{DValue, DcborError, MAX_CAP};

/// The host-journal record type (NON-critical: bit 15 clear, so an older reader skips it).
pub const RECORD_TYPE: u16 = 0x0045;
/// The one payload version this codec reads and writes.
pub const PAYLOAD_VERSION: u16 = 1;
/// The storage service's webhook directory on a card (the storage release's tmpfiles fragment).
pub const WEBHOOK_DIR: &str = "/var/lib/nv-stx/services/storage/webhook";
/// The directory, below the agent's StateDirectory (`/var/lib/nv-stx/agent`, 0700 `nvstx-agent`), where the agent
/// stages a file's content for the helper, as `<sha256 hex>`.
pub const STAGED_DIR: &str = "/var/lib/nv-stx/agent/webhook-staged";
/// [`STAGED_DIR`]'s last component, below the agent's state root (the helper walks `var/lib/nv-stx`, `agent`, then
/// this, each beneath its parent's descriptor).
pub const STAGED_LEAF: &str = "webhook-staged";
/// [`WEBHOOK_DIR`]'s components below `/var/lib/nv-stx`, in order: the helper walks them beneath descriptors.
pub const WEBHOOK_COMPONENTS: [&str; 3] = ["services", "storage", "webhook"];
/// The role unit whose account owns every webhook file (`core_layout::role_account`).
pub const STORAGE_UNIT: &str = "nv-stx-storage.service";
/// The one service with webhook files: the helper request's `service` (`install_webhook_file`).
pub const SERVICE: &str = "storage";
/// The longest name.
pub const MAX_NAME: usize = 64;
/// The shortest signing key (the webhook signer's `KEY_MIN`).
pub const KEY_MIN: usize = 24;
/// The longest signing key (the webhook signer's `KEY_MAX`).
pub const KEY_MAX: usize = 64;
/// The largest trust-anchor file (storage's `webhook_files::MAX_ANCHOR_FILE`).
pub const MAX_ANCHOR_BYTES: usize = 64 * 1024;

/// Whether `name` is a webhook destination name: `[a-z0-9][a-z0-9._-]{0,63}`.
#[must_use]
pub fn name_ok(name: &str) -> bool {
    let first = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    (1..=MAX_NAME).contains(&name.len())
        && name.bytes().next().is_some_and(first)
        && name
            .bytes()
            .all(|c| first(c) || matches!(c, b'.' | b'_' | b'-'))
}

/// What a webhook file is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum WebhookFileKind {
    /// A destination's signing key: `<name>.key`.
    Key,
    /// The trust anchors the destinations' servers chain to: `<name>-ca.pem`.
    TrustAnchor,
}

impl WebhookFileKind {
    /// The record's code: 1 key, 2 trust_anchor.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Key => 1,
            Self::TrustAnchor => 2,
        }
    }

    /// The kind of a record code; `None` for any other.
    #[must_use]
    pub const fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::Key),
            2 => Some(Self::TrustAnchor),
            _ => None,
        }
    }

    /// The wire word (`key`, `trust_anchor`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Key => "key",
            Self::TrustAnchor => "trust_anchor",
        }
    }

    /// The kind of a wire word; `None` for any other.
    #[must_use]
    pub fn parse(word: &str) -> Option<Self> {
        match word {
            "key" => Some(Self::Key),
            "trust_anchor" => Some(Self::TrustAnchor),
            _ => None,
        }
    }

    /// The content lengths the kind accepts.
    #[must_use]
    pub const fn bounds(self) -> (usize, usize) {
        match self {
            Self::Key => (KEY_MIN, KEY_MAX),
            Self::TrustAnchor => (1, MAX_ANCHOR_BYTES),
        }
    }

    /// The file name of `name`'s file of this kind, directly in [`WEBHOOK_DIR`]; `None` for a name outside
    /// [`name_ok`].
    #[must_use]
    pub fn file_name(self, name: &str) -> Option<String> {
        name_ok(name).then(|| match self {
            Self::Key => format!("{name}.key"),
            Self::TrustAnchor => format!("{name}-ca.pem"),
        })
    }
}

/// The `0x0045` payload: what was delivered, by digest; never the content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebhookFileDelivery {
    /// Key 1: the destination name.
    pub name: String,
    /// Key 2: the file's kind.
    pub kind: WebhookFileKind,
    /// Key 3: the content's SHA-256.
    pub sha256: [u8; 32],
    /// Key 4: the content's length.
    pub bytes: u64,
}

impl WebhookFileDelivery {
    /// The rules the types cannot hold: the name grammar and the kind's length bounds.
    ///
    /// # Errors
    /// [`RecordError::Rule`] for the rule broken.
    pub fn validate(&self) -> Result<(), RecordError> {
        if !name_ok(&self.name) {
            return Err(RecordError::Rule("name is not a webhook destination name"));
        }
        let (lo, hi) = self.kind.bounds();
        if !usize::try_from(self.bytes).is_ok_and(|n| (lo..=hi).contains(&n)) {
            return Err(RecordError::Rule("bytes is outside the kind's bounds"));
        }
        Ok(())
    }

    /// The content's SHA-256 as 64 lowercase hex characters (the staged file's name).
    #[must_use]
    pub fn sha256_hex(&self) -> String {
        hex(&self.sha256)
    }
}

/// `bytes` as lowercase hex.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        for nibble in [b >> 4, b & 0x0f] {
            s.push(HEX.get(usize::from(nibble)).map_or('0', |h| char::from(*h)));
        }
    }
    s
}

/// Why a payload is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordError {
    /// The bytes are not one `nvstx-dcbor-v1` item (SEAM-02 §3.16b D1-D6).
    Malformed(DcborError),
    /// A top-level key other than uint 1..4.
    UnknownKey,
    /// A `payload_version` other than [`PAYLOAD_VERSION`].
    UnknownPayloadVersion(u16),
    /// A field rule is broken; the text names it.
    Rule(&'static str),
}

impl std::fmt::Display for RecordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RecordError::Malformed(e) => write!(f, "0x0045 payload: {e}"),
            RecordError::UnknownKey => write!(f, "0x0045 payload: unknown key"),
            RecordError::UnknownPayloadVersion(v) => {
                write!(f, "0x0045 payload: unknown payload_version {v}")
            }
            RecordError::Rule(r) => write!(f, "0x0045 payload: {r}"),
        }
    }
}

impl std::error::Error for RecordError {}

const K_NAME: u64 = 1;
const K_KIND: u64 = 2;
const K_SHA256: u64 = 3;
const K_BYTES: u64 = 4;

/// Decodes a `0x0045` payload of the given `payload_version`.
///
/// # Errors
/// [`RecordError::UnknownPayloadVersion`] before any byte is read; [`RecordError::Malformed`] when the bytes are not
/// `nvstx-dcbor-v1`; [`RecordError::UnknownKey`] for a key outside 1..4; otherwise [`RecordError::Rule`].
pub fn decode(bytes: &[u8], payload_version: u16) -> Result<WebhookFileDelivery, RecordError> {
    if payload_version != PAYLOAD_VERSION {
        return Err(RecordError::UnknownPayloadVersion(payload_version));
    }
    let value = nv_stx_dcbor::decode(bytes, MAX_CAP).map_err(RecordError::Malformed)?;
    let DValue::Map(entries) = value else {
        return Err(RecordError::Rule("the payload is not a map"));
    };
    if entries
        .iter()
        .any(|(k, _)| !matches!(k, DValue::Uint(n) if (K_NAME..=K_BYTES).contains(n)))
    {
        return Err(RecordError::UnknownKey);
    }
    let need = |key: u64, what: &'static str| {
        entries
            .iter()
            .find(|(k, _)| *k == DValue::Uint(key))
            .map(|(_, v)| v)
            .ok_or(RecordError::Rule(what))
    };
    let DValue::Text(name) = need(K_NAME, "name is missing")? else {
        return Err(RecordError::Rule("name is not a tstr"));
    };
    let DValue::Uint(kind) = need(K_KIND, "kind is missing")? else {
        return Err(RecordError::Rule("kind is not a uint"));
    };
    let kind = WebhookFileKind::from_code(*kind).ok_or(RecordError::Rule("kind is not 1 or 2"))?;
    let DValue::Bytes(sha) = need(K_SHA256, "sha256 is missing")? else {
        return Err(RecordError::Rule("sha256 is not a bstr"));
    };
    let sha256 = <[u8; 32]>::try_from(sha.as_slice())
        .map_err(|_| RecordError::Rule("sha256 is not 32 bytes"))?;
    let DValue::Uint(len) = need(K_BYTES, "bytes is missing")? else {
        return Err(RecordError::Rule("bytes is not a uint"));
    };
    let record = WebhookFileDelivery {
        name: name.clone(),
        kind,
        sha256,
        bytes: *len,
    };
    record.validate()?;
    Ok(record)
}

/// Encodes a record as its `payload_version` 1 bytes.
///
/// # Errors
/// [`RecordError::Rule`] when the record breaks a field rule, so the codec never writes a payload [`decode`] refuses.
pub fn encode(record: &WebhookFileDelivery) -> Result<Vec<u8>, RecordError> {
    record.validate()?;
    let map = vec![
        (DValue::Uint(K_NAME), DValue::Text(record.name.clone())),
        (
            DValue::Uint(K_KIND),
            DValue::Uint(u64::from(record.kind.code())),
        ),
        (
            DValue::Uint(K_SHA256),
            DValue::Bytes(record.sha256.to_vec()),
        ),
        (DValue::Uint(K_BYTES), DValue::Uint(record.bytes)),
    ];
    nv_stx_dcbor::encode(&DValue::Map(map)).map_err(RecordError::Malformed)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)] // test module; SEAM-01 §3.11
    use super::*;

    fn rec() -> WebhookFileDelivery {
        WebhookFileDelivery {
            name: "hooks".to_owned(),
            kind: WebhookFileKind::Key,
            sha256: [0x5A; 32],
            bytes: 32,
        }
    }

    fn map(entries: Vec<(DValue, DValue)>) -> Vec<u8> {
        nv_stx_dcbor::encode(&DValue::Map(entries)).unwrap()
    }

    /// PRESERVE: a record round-trips, and its bytes are the hand-built canonical map
    /// `a4 01 65 "hooks" 02 01 03 58 20 <32 B> 04 18 20`.
    #[test]
    fn a_delivery_round_trips_as_the_four_key_map() {
        let bytes = encode(&rec()).unwrap();
        let mut want = vec![0xA4, 0x01, 0x65];
        want.extend_from_slice(b"hooks");
        want.extend_from_slice(&[0x02, 0x01, 0x03, 0x58, 0x20]);
        want.extend_from_slice(&[0x5A; 32]);
        want.extend_from_slice(&[0x04, 0x18, 0x20]);
        assert_eq!(bytes, want);
        assert_eq!(decode(&bytes, PAYLOAD_VERSION).unwrap(), rec());
        assert_eq!(
            RECORD_TYPE & 0x8000,
            0,
            "host-journal type 0x0045 is not critical"
        );
    }

    /// DENY: an unknown version, an unknown key, a missing key, a bad name, kind, digest or length.
    #[test]
    fn a_bad_delivery_payload_is_a_typed_refusal() {
        let good = encode(&rec()).unwrap();
        assert_eq!(decode(&good, 2), Err(RecordError::UnknownPayloadVersion(2)));
        let entries = || {
            vec![
                (DValue::Uint(1), DValue::Text("hooks".into())),
                (DValue::Uint(2), DValue::Uint(1)),
                (DValue::Uint(3), DValue::Bytes(vec![0x5A; 32])),
                (DValue::Uint(4), DValue::Uint(32)),
            ]
        };
        let mut e = entries();
        e.push((DValue::Uint(5), DValue::Uint(1)));
        assert_eq!(decode(&map(e), 1), Err(RecordError::UnknownKey));
        for (i, v) in [
            (0, DValue::Text("a/b".into())),
            (0, DValue::Text("..".into())),
            (0, DValue::Text(String::new())),
            (1, DValue::Uint(3)),
            (2, DValue::Bytes(vec![0; 31])),
            (3, DValue::Uint(23)),
            (3, DValue::Uint(65)),
        ] {
            let mut e = entries();
            e[i].1 = v;
            assert!(
                matches!(decode(&map(e), 1), Err(RecordError::Rule(_))),
                "{i}"
            );
        }
        let mut e = entries();
        e.remove(3);
        assert!(matches!(decode(&map(e), 1), Err(RecordError::Rule(_))));
        let mut bad = rec();
        bad.name = "a\0b".into();
        assert!(encode(&bad).is_err());
        let anchors = WebhookFileDelivery {
            kind: WebhookFileKind::TrustAnchor,
            bytes: 65_536,
            ..rec()
        };
        assert!(encode(&anchors).is_ok());
        assert!(
            encode(&WebhookFileDelivery {
                bytes: 65_537,
                ..anchors
            })
            .is_err()
        );
    }

    /// The name grammar and the file names.
    #[test]
    fn names_and_file_names() {
        for bad in [
            "",
            "a/b",
            "..",
            ".a",
            "-a",
            "A",
            "a\0",
            "a b",
            &"a".repeat(65),
        ] {
            assert!(!name_ok(bad), "{bad:?}");
            assert!(WebhookFileKind::Key.file_name(bad).is_none());
        }
        assert_eq!(
            WebhookFileKind::Key.file_name("h.1").as_deref(),
            Some("h.1.key")
        );
        assert_eq!(
            WebhookFileKind::TrustAnchor.file_name("h").as_deref(),
            Some("h-ca.pem")
        );
        assert_eq!(WebhookFileKind::parse("cert"), None);
        assert_eq!(
            WebhookFileKind::parse("trust_anchor"),
            Some(WebhookFileKind::TrustAnchor)
        );
    }
}
