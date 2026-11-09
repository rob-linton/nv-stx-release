//! `ArtifactDigest`, the identity of an `.nvx` artifact (SEAM-02 §3.7b).
//!
//! SEAM-19 §3.14 owns the meaning and the text form: the SHA-256 of the RFC 8785 canonical `manifest.json`, which
//! binds every file digest. This crate only declares the type and its encodings; it never computes the digest
//! (no cryptography in `nv-stx-types`, SEAM-02 §1). `nv-stx-package` computes and checks it and re-exports this
//! type (`pub use nv_stx_types::ArtifactDigest;`); no crate declares a second artifact or release digest type.

use core::fmt;
use core::str::FromStr;

use crate::error::DomainError;

/// Text prefix of the one canonical form (SEAM-19 §3.14).
const PREFIX: &[u8] = b"sha256:";
/// Length of the canonical text: the prefix plus 64 lowercase hex digits.
const TEXT_LEN: usize = 7 + 64;
const HEX: &[u8; 16] = b"0123456789abcdef";

/// SHA-256 of `JCS(manifest.json)` (SEAM-19 §3.14); computed only by `nv-stx-package`.
///
/// Text and JSON form: `"sha256:"` followed by exactly 64 lowercase hex digits; any other spelling is rejected
/// (SEAM-02 §3.16). DM-CBE form: the 32 raw bytes, with no length prefix and no struct header. `Ord` is the
/// unsigned byte order of the digest.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ArtifactDigest(pub [u8; 32]);

impl ArtifactDigest {
    /// The DM-CBE/1 encoding: exactly the 32 raw bytes (SEAM-02 §3.16).
    pub const fn to_cbe(&self) -> [u8; 32] {
        self.0
    }

    /// Decodes the DM-CBE/1 encoding. Every 32-byte value is a valid digest, so this cannot fail; the length is
    /// fixed by the type.
    pub const fn from_cbe(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The digest bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The value of one lowercase hex digit; uppercase and every other byte are rejected.
const fn hex_value(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

impl FromStr for ArtifactDigest {
    type Err = DomainError;

    /// Accepts exactly `"sha256:"` plus 64 lowercase hex digits (SEAM-02 §3.16, SEAM-19 §3.14). Uppercase hex,
    /// another prefix, another length, whitespace or any other byte gives `DomainError::NonCanonicalText`. The
    /// check runs on bytes, so a multi-byte UTF-8 character can never pass for a digit, and nothing is allocated.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let b = s.as_bytes();
        if b.len() != TEXT_LEN {
            return Err(DomainError::NonCanonicalText);
        }
        let (prefix, digits) = b.split_at(PREFIX.len());
        if prefix != PREFIX {
            return Err(DomainError::NonCanonicalText);
        }
        let mut out = [0u8; 32];
        // `digits` is exactly 64 bytes here, so the 32 pairs leave no remainder.
        for (o, &[h, l]) in out.iter_mut().zip(digits.as_chunks::<2>().0) {
            let (Some(hi), Some(lo)) = (hex_value(h), hex_value(l)) else {
                return Err(DomainError::NonCanonicalText);
            };
            *o = (hi << 4) | lo;
        }
        Ok(Self(out))
    }
}

impl fmt::Display for ArtifactDigest {
    /// `"sha256:"` plus 64 lowercase hex digits.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = [0u8; TEXT_LEN];
        let (prefix, digits) = buf.split_at_mut(PREFIX.len());
        prefix.copy_from_slice(PREFIX);
        for (pair, byte) in digits.as_chunks_mut::<2>().0.iter_mut().zip(self.0) {
            *pair = [HEX[usize::from(byte >> 4)], HEX[usize::from(byte & 0x0f)]];
        }
        // The buffer holds only ASCII written above, so it is valid UTF-8.
        f.write_str(core::str::from_utf8(&buf).map_err(|_| fmt::Error)?)
    }
}

impl fmt::Debug for ArtifactDigest {
    /// A digest is public, so `Debug` shows the canonical text.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ArtifactDigest({self})")
    }
}

/// SEAM-19's `artifact_kind` (OD-DEP-09), declared here for L1 carriers (SEAM-02 §3.7c, 0.15) and re-exported by
/// `nv-stx-package`. SEAM-19 owns the meaning and the set; DM owns this declaration and its text/JSON form.
///
/// Text and JSON: the kebab-case string of [`Self::as_str`]; any other string is refused (no catch-all variant). The
/// set is append-only, a new kind being a SEAM-19 decision first. A retired text form
/// ([`RETIRED_ARTIFACT_KINDS`]) is never a kind again and never decodes as another one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize, serde::Deserialize),
    serde(rename_all = "kebab-case")
)]
pub enum ArtifactKind {
    Core,
    DataService,
    KmsService,
    ManagementService,
    Provider,
    Plugin,
    NativeDependency,
    ThirdPartyRuntime,
    Profile,
}

/// `artifact_kind` text forms that were once valid and are retired: refused with
/// [`DomainError::UnsupportedSchema`] (kind `unsupported_feature`), never with the unknown-text refusal, so an old
/// peer's artifact of that kind is told "unsupported" rather than "malformed".
///
/// `debug-tool`: retired by operator ruling q78; never reuse.
pub const RETIRED_ARTIFACT_KINDS: [&str; 1] = ["debug-tool"];

impl ArtifactKind {
    /// Every kind, in SEAM-19's order.
    pub const ALL: [ArtifactKind; 9] = [
        Self::Core,
        Self::DataService,
        Self::KmsService,
        Self::ManagementService,
        Self::Provider,
        Self::Plugin,
        Self::NativeDependency,
        Self::ThirdPartyRuntime,
        Self::Profile,
    ];

    /// Whether `s` is a retired `artifact_kind` text form ([`RETIRED_ARTIFACT_KINDS`]).
    pub fn is_retired(s: &str) -> bool {
        RETIRED_ARTIFACT_KINDS.contains(&s)
    }

    /// The text and JSON form (SEAM-02 §3.7c).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::DataService => "data-service",
            Self::KmsService => "kms-service",
            Self::ManagementService => "management-service",
            Self::Provider => "provider",
            Self::Plugin => "plugin",
            Self::NativeDependency => "native-dependency",
            Self::ThirdPartyRuntime => "third-party-runtime",
            Self::Profile => "profile",
        }
    }
}

impl fmt::Display for ArtifactKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ArtifactKind {
    type Err = DomainError;

    /// Exactly one of the nine text forms; a retired form gives `DomainError::UnsupportedSchema`, and another case,
    /// separator or value gives `DomainError::NonCanonicalText`.
    fn from_str(s: &str) -> Result<Self, DomainError> {
        if Self::is_retired(s) {
            return Err(DomainError::UnsupportedSchema);
        }
        Self::ALL
            .into_iter()
            .find(|k| k.as_str() == s)
            .ok_or(DomainError::NonCanonicalText)
    }
}

#[cfg(feature = "serde")]
mod serde_impl {
    use core::fmt;

    use serde::de::{self, Visitor};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::ArtifactDigest;

    impl Serialize for ArtifactDigest {
        /// The canonical text form (SEAM-02 §3.16).
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.collect_str(self)
        }
    }

    struct DigestVisitor;

    impl Visitor<'_> for DigestVisitor {
        type Value = ArtifactDigest;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a string \"sha256:\" followed by 64 lowercase hex digits")
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<ArtifactDigest, E> {
            // The rejected input is not echoed: it is untrusted and unbounded (SEAM-20 INV-ERR-05 spirit).
            v.parse().map_err(|_| {
                E::invalid_value(
                    de::Unexpected::Other("a non-canonical digest string"),
                    &self,
                )
            })
        }
    }

    impl<'de> Deserialize<'de> for ArtifactDigest {
        /// Only a JSON string in the canonical form is accepted; numbers, null, booleans, arrays and objects are
        /// rejected by the deserializer's type check (`deserialize_str` visits strings only).
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            d.deserialize_str(DigestVisitor)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str =
        include_str!("../../../schemas/records/dm/fixtures/artifact/artifact-digest.v1.json");

    fn fixture() -> serde_json::Value {
        serde_json::from_str(FIXTURE).unwrap()
    }

    fn cases<'a>(v: &'a serde_json::Value, list: &str) -> &'a Vec<serde_json::Value> {
        let c = v[list].as_array().unwrap();
        assert!(!c.is_empty(), "{list} must not be empty");
        c
    }

    fn unhex(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    /// CT-DM-28 and CT-DM-22: every valid fixture case parses, prints back to the same text, and its DM-CBE form
    /// is exactly the fixture's 32 bytes; decoding those bytes gives the same value.
    #[test]
    fn ct_dm_28_valid_text_round_trips_and_cbe_is_32_raw_bytes() {
        let v = fixture();
        for c in cases(&v, "valid") {
            let name = c["name"].as_str().unwrap();
            let text = c["text"].as_str().unwrap();
            let raw = unhex(c["cbe_hex"].as_str().unwrap());
            let d: ArtifactDigest = text.parse().unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(d.to_string(), text, "{name}: Display");
            assert_eq!(d.to_cbe(), raw, "{name}: DM-CBE bytes");
            assert_eq!(d.to_cbe().len(), 32, "{name}: DM-CBE length");
            assert_eq!(ArtifactDigest::from_cbe(raw), d, "{name}: DM-CBE decode");
            assert_eq!(d.as_bytes(), &raw, "{name}: as_bytes");
            assert_eq!(
                format!("{d:?}"),
                format!("ArtifactDigest({text})"),
                "{name}: Debug"
            );
        }
    }

    /// CT-DM-28: every non-canonical spelling is rejected with `NonCanonicalText`. Paired positive: the valid cases
    /// above, and the canonical neighbour of the first invalid case, are accepted.
    #[test]
    fn ct_dm_28_non_canonical_text_is_rejected() {
        let v = fixture();
        for c in cases(&v, "invalid_text") {
            let name = c["name"].as_str().unwrap();
            let text = c["text"].as_str().unwrap();
            assert_eq!(
                text.parse::<ArtifactDigest>(),
                Err(DomainError::NonCanonicalText),
                "{name}: {text:?} must be rejected"
            );
        }
        let first = cases(&v, "invalid_text")[0]["text"].as_str().unwrap();
        assert!(first.to_lowercase().parse::<ArtifactDigest>().is_ok());
    }

    /// CT-DM-28: the JSON form is the canonical string; valid strings round-trip, and every non-string JSON value
    /// and every non-canonical string is rejected.
    #[test]
    fn ct_dm_28_json_is_the_canonical_string_only() {
        let v = fixture();
        for c in cases(&v, "valid") {
            let text = c["text"].as_str().unwrap();
            let d: ArtifactDigest = serde_json::from_value(c["text"].clone()).unwrap();
            assert_eq!(
                serde_json::to_value(d).unwrap(),
                serde_json::Value::from(text)
            );
        }
        for c in cases(&v, "invalid_json") {
            let name = c["name"].as_str().unwrap();
            assert!(
                serde_json::from_value::<ArtifactDigest>(c["json"].clone()).is_err(),
                "{name}: a non-string JSON value must be rejected"
            );
        }
        for c in cases(&v, "invalid_text") {
            let name = c["name"].as_str().unwrap();
            assert!(
                serde_json::from_value::<ArtifactDigest>(c["text"].clone()).is_err(),
                "{name}: a non-canonical JSON string must be rejected"
            );
        }
    }

    /// `Ord` is the unsigned byte order of the digest, the order of the DM-CBE bytes.
    #[test]
    fn ordering_is_byte_order() {
        let a = ArtifactDigest([0u8; 32]);
        let mut b = [0u8; 32];
        b[31] = 1;
        let b = ArtifactDigest(b);
        let mut c = [0u8; 32];
        c[0] = 0x80;
        let c = ArtifactDigest(c);
        assert!(a < b && b < c);
        assert_eq!(a.to_cbe().cmp(&c.to_cbe()), a.cmp(&c));
    }

    /// CT-DM-34 PRESERVE: the nine values are SEAM-19 §3.14's `artifact_kind` list (OD-DEP-09), transcribed from the
    /// seam text less `debug-tool` (retired by operator ruling q78), and equal the manifest schema's enum, a second
    /// independent source.
    #[test]
    fn ct_dm_34_artifact_kind_wire_values() {
        let seam_19 = "core, data-service, kms-service, management-service, provider, plugin, native-dependency, \
                       third-party-runtime, profile";
        let ours: Vec<&str> = ArtifactKind::ALL.iter().map(|k| k.as_str()).collect();
        assert_eq!(ours, seam_19.split(", ").collect::<Vec<_>>());
        let schema: serde_json::Value = serde_json::from_str(include_str!(
            "../../../schemas/formats/artifact-manifest.v1.schema.json"
        ))
        .unwrap();
        let mut from_schema: Vec<String> = schema["$defs"]["artifact_kind"]["enum"]
            .as_array()
            .expect("the manifest schema enumerates artifact_kind")
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        let mut sorted: Vec<String> = ours.iter().map(|s| (*s).to_owned()).collect();
        from_schema.sort();
        sorted.sort();
        assert_eq!(sorted, from_schema);
        for k in ArtifactKind::ALL {
            assert_eq!(k.as_str().parse::<ArtifactKind>(), Ok(k));
            assert_eq!(k.to_string(), k.as_str());
        }
    }

    /// CT-DM-34 DENY: an unknown value, another case and another separator are refused.
    #[test]
    fn ct_dm_34_artifact_kind_refuses_other_spellings() {
        for bad in [
            "",
            "Core",
            "CORE",
            "data_service",
            "dataService",
            "kernel",
            "core ",
            "debug-tools",
            "Debug-Tool",
        ] {
            assert_eq!(
                bad.parse::<ArtifactKind>(),
                Err(DomainError::NonCanonicalText),
                "{bad:?}"
            );
        }
    }

    /// Operator ruling q78 DENY: the retired `debug-tool` is refused as unsupported (`DM_UNSUPPORTED_SCHEMA`, kind
    /// `unsupported_feature`), never as a kind and never as another kind's spelling; with `serde` it does not decode.
    #[test]
    fn retired_debug_tool_is_refused_as_unsupported() {
        assert!(ArtifactKind::is_retired("debug-tool"));
        assert_eq!(
            "debug-tool".parse::<ArtifactKind>(),
            Err(DomainError::UnsupportedSchema)
        );
        assert!(
            ArtifactKind::ALL
                .iter()
                .all(|k| !ArtifactKind::is_retired(k.as_str()))
        );
        #[cfg(feature = "serde")]
        assert!(serde_json::from_str::<ArtifactKind>("\"debug-tool\"").is_err());
    }

    /// CT-DM-34 with the `serde` feature: the JSON form is the text form, and other spellings are refused.
    #[cfg(feature = "serde")]
    #[test]
    fn ct_dm_34_artifact_kind_json() {
        for k in ArtifactKind::ALL {
            let j = serde_json::to_string(&k).unwrap();
            assert_eq!(j, format!("\"{}\"", k.as_str()));
            assert_eq!(serde_json::from_str::<ArtifactKind>(&j).unwrap(), k);
        }
        for bad in ["\"Core\"", "\"data_service\"", "\"kernel\"", "1", "null"] {
            assert!(serde_json::from_str::<ArtifactKind>(bad).is_err(), "{bad}");
        }
    }
}
