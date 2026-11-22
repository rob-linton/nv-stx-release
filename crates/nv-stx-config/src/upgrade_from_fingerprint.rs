//! The host-journal `0x0044 CoreUpgradeFromFingerprint` payload, version 1 (XO ruling on #3905's MAJOR, option 2: a
//! failed first upgrade from a `dpkg`-installed core settles by its from fingerprint; SEAM-19 §3.20 registry row owed to
//! the docs PR). A DEP payload, NON-critical (bit 15 clear), so a reader that does not know it skips it.
//!
//! When a core upgrade starts from the bootstrap core (`from_digest` all zero, "digest unknown": a core installed by
//! `dpkg -i`, never staged), the agent journals this record in the batch of the `started` `0x8041` record. It names the
//! upgrade and the SHA-256 of the running executable (`/proc/self/exe`, hashed once at agent start, before the unsafe
//! boundary). It is a fingerprint of the old core's agent binary, never an artifact digest: it never fills
//! `from_digest`, `loaded_digest_after_restart` or any other artifact-digest field.
//!
//! The one encoder and decoder of the record. The payload is an `nvstx-dcbor-v1` map with uint keys (SEAM-02 §3.16b,
//! through `nv-stx-dcbor`), decoded strictly, exactly as the `0x8041` codec (`upgrade_record`) does; the
//! `payload_version` travels in the journal frame and is the second argument of [`decode`].
//!
//! | Key | Field | Rule |
//! |---|---|---|
//! | 1 | `upgrade_id` | bstr, 16 bytes: a SEAM-02 `OperationId`, never all-zero |
//! | 2 | `from_exe_sha256` | bstr, 32 bytes, never all-zero |
//!
//! Both keys are required. An unknown key, a missing key, a wrong type or length, an all-zero value and an unknown
//! `payload_version` are typed refusals, and [`encode`] refuses what [`decode`] refuses. A new field or rule is
//! `payload_version` 2.

use nv_stx_dcbor::{DValue, DcborError, MAX_CAP};
use nv_stx_types::id::OperationId;

/// The host-journal record type of this payload (NON-critical: bit 15 clear, so an older reader skips it).
pub const RECORD_TYPE: u16 = 0x0044;
/// The one payload version this codec reads and writes.
pub const PAYLOAD_VERSION: u16 = 1;

/// The `0x0044` payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoreUpgradeFromFingerprint {
    /// Key 1: the upgrade whose `started` record this fingerprint joined; never all-zero (SEAM-02 INV-DM-24).
    pub upgrade_id: OperationId,
    /// Key 2: the SHA-256 of the agent executable that started the upgrade; never all-zero, never an artifact digest.
    pub from_exe_sha256: [u8; 32],
}

/// Why a payload is refused. The record is not critical: its reader treats a refused one as no fingerprint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordError {
    /// The bytes are not one `nvstx-dcbor-v1` item (SEAM-02 §3.16b D1-D6).
    Malformed(DcborError),
    /// A top-level key other than uint 1..2.
    UnknownKey,
    /// A `payload_version` other than [`PAYLOAD_VERSION`].
    UnknownPayloadVersion(u16),
    /// A field rule is broken; the text names it.
    Rule(&'static str),
}

impl RecordError {
    /// The class name of the refusal.
    pub fn class(&self) -> &'static str {
        match self {
            RecordError::Malformed(_) => "Malformed",
            RecordError::UnknownKey => "UnknownKey",
            RecordError::UnknownPayloadVersion(_) => "UnknownPayloadVersion",
            RecordError::Rule(_) => "Rule",
        }
    }
}

impl std::fmt::Display for RecordError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RecordError::Malformed(e) => write!(f, "0x0044 payload: {e}"),
            RecordError::UnknownKey => write!(f, "0x0044 payload: unknown key"),
            RecordError::UnknownPayloadVersion(v) => {
                write!(f, "0x0044 payload: unknown payload_version {v}")
            }
            RecordError::Rule(r) => write!(f, "0x0044 payload: {r}"),
        }
    }
}

impl std::error::Error for RecordError {}

const K_UPGRADE_ID: u64 = 1;
const K_FROM_EXE: u64 = 2;
const K_LAST: u64 = K_FROM_EXE;

/// Decodes a `0x0044` payload of the given `payload_version`.
///
/// # Errors
/// [`RecordError::UnknownPayloadVersion`] before any byte is read; [`RecordError::Malformed`] when the bytes are not
/// `nvstx-dcbor-v1`; [`RecordError::UnknownKey`] for any top-level key outside 1..2; otherwise [`RecordError::Rule`]
/// for the first rule broken (a missing key, a wrong type or length, or an all-zero value).
pub fn decode(
    bytes: &[u8],
    payload_version: u16,
) -> Result<CoreUpgradeFromFingerprint, RecordError> {
    // SEAM-19 INV-DEP-62's rules: an unknown payload_version is a typed refusal, before any byte is parsed
    if payload_version != PAYLOAD_VERSION {
        return Err(RecordError::UnknownPayloadVersion(payload_version));
    }
    let value = nv_stx_dcbor::decode(bytes, MAX_CAP).map_err(RecordError::Malformed)?;
    let DValue::Map(entries) = value else {
        return Err(RecordError::Rule("the payload is not a map"));
    };
    // a key outside the v1 table is refused, never skipped
    if entries
        .iter()
        .any(|(k, _)| !matches!(k, DValue::Uint(n) if (1..=K_LAST).contains(n)))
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
    let record = CoreUpgradeFromFingerprint {
        // SEAM-02 INV-DM-24: upgrade_id is an OperationId, so an all-zero one is refused
        upgrade_id: OperationId::from_bytes(fixed::<16>(
            need(K_UPGRADE_ID, "upgrade_id is missing")?,
            "upgrade_id is not a 16-byte bstr",
        )?)
        .map_err(|_| RecordError::Rule("upgrade_id is all-zero, not an OperationId"))?,
        from_exe_sha256: fixed::<32>(
            need(K_FROM_EXE, "from_exe_sha256 is missing")?,
            "from_exe_sha256 is not a 32-byte bstr",
        )?,
    };
    record.validate()?;
    Ok(record)
}

/// Encodes a record as its `payload_version` 1 bytes.
///
/// # Errors
/// [`RecordError::Rule`] when the record breaks a field rule, so the codec never writes a payload [`decode`] refuses.
pub fn encode(record: &CoreUpgradeFromFingerprint) -> Result<Vec<u8>, RecordError> {
    record.validate()?;
    let map = vec![
        (
            DValue::Uint(K_UPGRADE_ID),
            DValue::Bytes(record.upgrade_id.as_bytes().to_vec()),
        ),
        (
            DValue::Uint(K_FROM_EXE),
            DValue::Bytes(record.from_exe_sha256.to_vec()),
        ),
    ];
    nv_stx_dcbor::encode(&DValue::Map(map)).map_err(RecordError::Malformed)
}

impl CoreUpgradeFromFingerprint {
    /// The rule the types cannot hold: the fingerprint is never all-zero (the bootstrap sentinel of `from_digest`, which
    /// must never be matched by anything).
    ///
    /// # Errors
    /// [`RecordError::Rule`] for the rule broken.
    pub fn validate(&self) -> Result<(), RecordError> {
        if self.from_exe_sha256 == [0; 32] {
            return Err(RecordError::Rule("from_exe_sha256 is all-zero"));
        }
        Ok(())
    }
}

fn fixed<const N: usize>(v: &DValue, what: &'static str) -> Result<[u8; N], RecordError> {
    match v {
        DValue::Bytes(b) => <[u8; N]>::try_from(b.as_slice()).map_err(|_| RecordError::Rule(what)),
        _ => Err(RecordError::Rule(what)),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)] // test module; SEAM-01 §3.11
    use super::*;

    const ID: [u8; 16] = [0x5A; 16];
    const EXE: [u8; 32] = [0xE1; 32];

    fn rec() -> CoreUpgradeFromFingerprint {
        CoreUpgradeFromFingerprint {
            upgrade_id: OperationId::from_bytes(ID).unwrap(),
            from_exe_sha256: EXE,
        }
    }

    /// The payload a map of `entries` encodes to, written through the dcbor encoder, never through [`encode`].
    fn map(entries: Vec<(DValue, DValue)>) -> Vec<u8> {
        nv_stx_dcbor::encode(&DValue::Map(entries)).unwrap()
    }

    fn good_entries() -> Vec<(DValue, DValue)> {
        vec![
            (DValue::Uint(1), DValue::Bytes(ID.to_vec())),
            (DValue::Uint(2), DValue::Bytes(EXE.to_vec())),
        ]
    }

    /// PRESERVE: a record round-trips byte for byte, and its bytes are exactly the canonical two-key map, hand-built:
    /// `a2 01 50 <16 B> 02 58 20 <32 B>`.
    #[test]
    fn a_fingerprint_round_trips_as_the_two_key_map() {
        let bytes = encode(&rec()).unwrap();
        let mut want = vec![0xA2, 0x01, 0x50];
        want.extend_from_slice(&ID);
        want.extend_from_slice(&[0x02, 0x58, 0x20]);
        want.extend_from_slice(&EXE);
        assert_eq!(bytes, want);
        assert_eq!(bytes, map(good_entries()));
        assert_eq!(decode(&bytes, PAYLOAD_VERSION).unwrap(), rec());
        assert_eq!(RECORD_TYPE & 0x8000, 0, "0x0044 is not critical");
    }

    /// DENY: each refusal class, on decode.
    #[test]
    fn a_bad_fingerprint_payload_is_a_typed_refusal() {
        let good = map(good_entries());
        // unknown payload_version, before any byte is read (even good bytes)
        for v in [0, 2, u16::MAX] {
            assert_eq!(decode(&good, v), Err(RecordError::UnknownPayloadVersion(v)));
        }
        assert_eq!(
            decode(b"\xff", 0),
            Err(RecordError::UnknownPayloadVersion(0))
        );
        // unknown keys: 0, 3 and a text key
        for extra in [
            (DValue::Uint(0), DValue::Uint(1)),
            (DValue::Uint(3), DValue::Uint(1)),
            (DValue::Text("x".to_owned()), DValue::Uint(1)),
        ] {
            let mut e = good_entries();
            e.push(extra);
            assert_eq!(
                decode(&map(e), PAYLOAD_VERSION),
                Err(RecordError::UnknownKey)
            );
        }
        // wrong lengths and types
        let with = |k: u64, v: DValue| {
            let mut e = good_entries();
            e.retain(|(key, _)| *key != DValue::Uint(k));
            e.push((DValue::Uint(k), v));
            e.sort_by_key(|(key, _)| match key {
                DValue::Uint(n) => *n,
                _ => u64::MAX,
            });
            map(e)
        };
        for (bytes, why) in [
            (
                with(1, DValue::Bytes(vec![0x5A; 15])),
                "upgrade_id is not a 16-byte bstr",
            ),
            (
                with(1, DValue::Bytes(vec![0x5A; 17])),
                "upgrade_id is not a 16-byte bstr",
            ),
            (
                with(1, DValue::Bytes(vec![0; 16])),
                "upgrade_id is all-zero, not an OperationId",
            ),
            (with(1, DValue::Uint(5)), "upgrade_id is not a 16-byte bstr"),
            (
                with(2, DValue::Bytes(vec![0xE1; 31])),
                "from_exe_sha256 is not a 32-byte bstr",
            ),
            (
                with(2, DValue::Bytes(vec![0xE1; 33])),
                "from_exe_sha256 is not a 32-byte bstr",
            ),
            (
                with(2, DValue::Text("e1".to_owned())),
                "from_exe_sha256 is not a 32-byte bstr",
            ),
            (
                with(2, DValue::Bytes(vec![0; 32])),
                "from_exe_sha256 is all-zero",
            ),
            (
                map(vec![(DValue::Uint(2), DValue::Bytes(EXE.to_vec()))]),
                "upgrade_id is missing",
            ),
            (
                map(vec![(DValue::Uint(1), DValue::Bytes(ID.to_vec()))]),
                "from_exe_sha256 is missing",
            ),
            (
                nv_stx_dcbor::encode(&DValue::Bytes(EXE.to_vec())).unwrap(),
                "the payload is not a map",
            ),
        ] {
            assert_eq!(
                decode(&bytes, PAYLOAD_VERSION),
                Err(RecordError::Rule(why)),
                "{why}"
            );
        }
        // not dcbor: a trailing byte, keys out of order, an empty payload
        let mut trailing = good.clone();
        trailing.push(0x00);
        let mut swapped = vec![0xA2, 0x02, 0x58, 0x20];
        swapped.extend_from_slice(&EXE);
        swapped.extend_from_slice(&[0x01, 0x50]);
        swapped.extend_from_slice(&ID);
        for bytes in [trailing, swapped, Vec::new()] {
            assert!(
                matches!(
                    decode(&bytes, PAYLOAD_VERSION),
                    Err(RecordError::Malformed(_))
                ),
                "{bytes:02x?}"
            );
        }
    }

    /// DENY: encode refuses what decode refuses (an all-zero fingerprint), so the codec never writes it.
    #[test]
    fn encode_refuses_an_all_zero_fingerprint() {
        let mut r = rec();
        r.from_exe_sha256 = [0; 32];
        assert_eq!(
            encode(&r),
            Err(RecordError::Rule("from_exe_sha256 is all-zero"))
        );
        assert_eq!(
            RecordError::Rule("x").class(),
            "Rule",
            "the class names the refusal"
        );
    }
}
