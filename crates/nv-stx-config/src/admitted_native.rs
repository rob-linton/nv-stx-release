//! The admitted native-shim document `nv-stx.admitted-native.v1` (S4.13 slice 2; the SEAM-19 owner's ruling R34 of
//! nv-stx3 and the SEAM-16 owner's ruling R-S413-2b of nv-stx6, 16 November 2026; code first under pilot, the SEAM-19
//! and SEAM-16 rows in the daily docs PR).
//!
//! nv-stx-agent writes it at each storage launch, beside storage's `current.json`, as
//! [`RELATIVE_PATH`] (`/var/lib/nv-stx/services/storage/admitted-native.json` on a card), and nv-stx-storage reads it
//! once at CP-015 activation. It carries what the agent derived from its host journal about the shim release the
//! storage configuration selects (L4 key [`SELECTOR_KEY`]); storage builds SEAM-10's `AdmittedArtifact` from this file
//! alone (single source of truth: no default path, no other input).
//!
//! ```json
//! {"schema":"nv-stx.admitted-native.v1","selected":"sha256:<64 hex>","config_generation":3,
//!  "native_shim":{"path":"/var/lib/nv-stx/releases/native-deps/nvidia-shim/<release_id>/lib/libnvstx_nvidia_shim.so.1",
//!                 "sha256":"sha256:<64 hex>","signature":"signed","vendor_pins_digest":"sha256:<64 hex>"}}
//! ```
//!
//! - **One digest form.** Every digest member (`selected`, `native_shim.sha256`, `native_shim.vendor_pins_digest`) is
//!   `"sha256:"` plus 64 lowercase hex digits, the SEAM-02 `ArtifactDigest` text form; anything else is refused.
//!   `selected` is the shim release's artifact digest; the other two are file hashes taken from the signed manifest's
//!   `files[].sha256` (R-S413-2a: the vendor-pins digest is that of [`VENDOR_PINS`]).
//! - **Closed.** Every object refuses an unknown member, a repeated member is refused, `signature` is exactly
//!   `signed` or `unsigned_development` (R-S413-2b condition 7), `schema` is exactly [`SCHEMA`] and
//!   `config_generation` is at least 1.
//! - **Path.** Absolute, at most [`MAX_PATH_BYTES`] bytes, no `.` or `..` component and no NUL. Containment under the
//!   installed release (no symlink escape) is the consumer's check, on the real file system.
//! - **Bounded.** A document is at most [`MAX_BYTES`] bytes; a longer one is refused before it is parsed.
//! - **RDMA claims** (S4.13 task 5, WP-D3-13; SEAM-26 §3.8, SEAM-09 `RdmaDeviceReport.ownership`). The optional
//!   `rdma_claims` lists, from the agent's ownership registry at the launch, every `network-function` record whose
//!   `Use` nv-stx holds (owned by nv-stx, or delegated to it): at most [`MAX_RDMA_CLAIMS`] closed objects
//!   `{"selector":"fn/<bdf>","kind":"network-function","owner":3,"generation":1,"delegation":[<id>,<version>]|null}`.
//!   `selector` is a canonical SEAM-26 §3.2 `fn/` selector, each at most once; `owner` a §3.2 owner ordinal
//!   (`1..=0xFFFE`); `generation`, the delegation id and its version at least 1; `delegation` is null exactly when
//!   nv-stx is the owner. Absent means no claim, and a document without it is the document of before (it is never
//!   written empty). CP-015 opens a device context only on a claim for that device's function.
//!
//! This module is pure: it parses and renders bytes. Writing (temp, `fsync`, rename, 0440) is the agent's; opening
//! and the file-trust check (`fstat` of the open descriptor) are storage's.

use std::path::{Component, Path};
use std::str::FromStr;

use nv_stx_types::ArtifactDigest;
use nv_stx_types::id::NodeId;
use nv_stx_types::platform::{
    DelegationId, OwnerId, PlatformResourceKind, ResourceId, ResourceOwnerRef, Selector,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The document's `schema`.
pub const SCHEMA: &str = "nv-stx.admitted-native.v1";
/// The file name, in storage's configuration directory (beside `current.json`).
pub const FILE_NAME: &str = "admitted-native.json";
/// The file, relative to the node state root `/var/lib/nv-stx` (SEAM-19 §3.9).
pub const RELATIVE_PATH: &str = "services/storage/admitted-native.json";
/// The largest document, in bytes.
pub const MAX_BYTES: usize = 4096;
/// The longest `native_shim.path`, in bytes (`PATH_MAX`).
pub const MAX_PATH_BYTES: usize = 4096;
/// The storage configuration key that selects the shim release (L4 `desired`; an `ArtifactDigest` text).
pub const SELECTOR_KEY: &str = "accelerators.shim_release";
/// The native-dependency package name of the shim release.
pub const SHIM_NAME: &str = "nvidia-shim";
/// The shim library, relative to the installed release directory (SEAM-10 §3.13, soname `libnvstx_nvidia_shim.so.1`).
pub const SHIM_LIBRARY: &str = "lib/libnvstx_nvidia_shim.so.1";
/// The vendor-pins manifest the release ships, relative to the release directory (R-S413-2a).
pub const VENDOR_PINS: &str = "share/nvidia-shim/vendor-pins.toml";
/// The most `rdma_claims` entries (SEAM-26 §3.5 bounds a record's delegations to 16; a card has fewer functions).
pub const MAX_RDMA_CLAIMS: usize = 16;

/// A SHA-256 in the document's one digest form, `"sha256:"` + 64 lowercase hex digits (module docs).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Sha256Text(pub [u8; 32]);

impl std::fmt::Debug for Sha256Text {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", ArtifactDigest(self.0))
    }
}

impl std::fmt::Display for Sha256Text {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", ArtifactDigest(self.0))
    }
}

impl FromStr for Sha256Text {
    type Err = DocumentError;

    /// Exactly `"sha256:"` plus 64 lowercase hex digits (`ArtifactDigest`'s text rule).
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        ArtifactDigest::from_str(s)
            .map(|d| Self(d.0))
            .map_err(|_| DocumentError::Digest)
    }
}

impl Serialize for Sha256Text {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&ArtifactDigest(self.0))
    }
}

impl<'de> Deserialize<'de> for Sha256Text {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        Self::from_str(&text).map_err(serde::de::Error::custom)
    }
}

/// The recorded signature state of the shim release: from the `0x8030` record's `signature_status` (1 `verified` is
/// `signed`, 2 `not_required_development` is `unsigned_development`), never from the manifest. Closed: any other value
/// is refused (R-S413-2b condition 7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Signature {
    /// Verified against the node's trust policy.
    Signed,
    /// Admitted unsigned in a development epoch: usable only by a node in development mode.
    UnsignedDevelopment,
}

/// `native_shim`: the facts the agent derived for the selected shim release.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeShim {
    /// The installed shim library: `<native-deps>/nvidia-shim/<release_id>/` + [`SHIM_LIBRARY`], canonical.
    pub path: String,
    /// The library's SHA-256, from the signed manifest's `files[]`.
    pub sha256: Sha256Text,
    /// The recorded signature state.
    pub signature: Signature,
    /// The SHA-256 of [`VENDOR_PINS`], from the signed manifest's `files[]` (R-S413-2a).
    pub vendor_pins_digest: Sha256Text,
}

/// A claim's resource kind: closed, `network-function` only (CP-015's device-context open, SEAM-26 §3.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClaimKind {
    /// One PF or VF, `fn/<bdf>`.
    NetworkFunction,
}

/// One `rdma_claims` entry: a SEAM-26 §3.2 `ResourceOwnerRef` on this node, of a function nv-stx may `Use` (module
/// docs).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RdmaClaim {
    /// `fn/<bdf>`, canonical (SEAM-26 §3.2).
    pub selector: String,
    /// The record's kind.
    pub kind: ClaimKind,
    /// The record's owner ordinal at the launch.
    pub owner: u64,
    /// The record's generation at the launch.
    pub generation: u64,
    /// `[id, version]` of the delegation nv-stx holds; null when nv-stx owns the function. Required (null or a pair).
    #[serde(deserialize_with = "nullable")]
    pub delegation: Option<[u32; 2]>,
}

/// A claim's checked kind, selector, owner and delegation.
type ClaimFields = (
    PlatformResourceKind,
    Selector,
    OwnerId,
    Option<(DelegationId, u32)>,
);

/// A required member whose value may be null.
fn nullable<'de, D: Deserializer<'de>>(d: D) -> Result<Option<[u32; 2]>, D::Error> {
    Option::<[u32; 2]>::deserialize(d)
}

impl RdmaClaim {
    /// The claim of `r` (its node is the reader's own and is not written).
    #[must_use]
    pub fn of(r: &ResourceOwnerRef) -> Self {
        Self {
            selector: r.resource.selector.as_str().to_owned(),
            kind: ClaimKind::NetworkFunction,
            owner: u64::from(r.owner.get()),
            generation: r.generation,
            delegation: r.delegation.map(|(id, v)| [id.0, v]),
        }
    }

    /// The claim as a SEAM-26 §3.2 `ResourceOwnerRef` on `node`.
    ///
    /// # Errors
    /// [`DocumentError::Claim`] for what [`AdmittedNative::check`] refuses in a claim.
    pub fn owner_ref(&self, node: NodeId) -> Result<ResourceOwnerRef, DocumentError> {
        let (kind, selector, owner, delegation) = self.fields()?;
        Ok(ResourceOwnerRef {
            kind,
            resource: ResourceId { node, selector },
            owner,
            generation: self.generation,
            delegation,
        })
    }

    /// The claim's checked fields (module docs).
    fn fields(&self) -> Result<ClaimFields, DocumentError> {
        let kind = match self.kind {
            ClaimKind::NetworkFunction => PlatformResourceKind::NetworkFunction,
        };
        let selector = Selector::parse(&self.selector).map_err(|_| DocumentError::Claim)?;
        if !kind.admits(&selector) {
            return Err(DocumentError::Claim);
        }
        let owner = u16::try_from(self.owner)
            .ok()
            .and_then(|o| OwnerId::new(o).ok())
            .ok_or(DocumentError::Claim)?;
        let delegation = match self.delegation {
            None => None,
            Some([id, version]) if id >= 1 && version >= 1 => Some((DelegationId(id), version)),
            Some(_) => return Err(DocumentError::Claim),
        };
        if self.generation == 0 {
            return Err(DocumentError::Claim);
        }
        Ok((kind, selector, owner, delegation))
    }
}

/// The document (module docs).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmittedNative {
    /// Exactly [`SCHEMA`].
    pub schema: String,
    /// The artifact digest of the selected shim release: the value of [`SELECTOR_KEY`] the agent read.
    pub selected: Sha256Text,
    /// The generation of storage's effective configuration (`current.json`) the agent read the selector from.
    pub config_generation: u64,
    /// The release's facts.
    pub native_shim: NativeShim,
    /// The functions nv-stx may `Use` (module docs, "RDMA claims"); absent when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rdma_claims: Vec<RdmaClaim>,
}

/// Why a document is refused. No variant carries document bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DocumentError {
    /// More than [`MAX_BYTES`] bytes.
    TooLarge,
    /// Not UTF-8 JSON, a repeated member, an unknown or missing member, or a value of the wrong type or outside its
    /// closed set.
    Malformed,
    /// `schema` is not [`SCHEMA`].
    Schema,
    /// `config_generation` is 0.
    Generation,
    /// A digest member is not `"sha256:"` + 64 lowercase hex digits.
    Digest,
    /// `native_shim.path` is not absolute, is too long, or holds a `.`/`..` component or a NUL.
    Path,
    /// `rdma_claims` holds more than [`MAX_RDMA_CLAIMS`] entries, a repeated selector, or an entry whose selector is no
    /// canonical `fn/` selector, whose owner is no §3.2 ordinal, or whose generation, delegation id or version is 0.
    Claim,
}

impl std::fmt::Display for DocumentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "the document is larger than its bound",
            Self::Malformed => "the document is not a well-formed nv-stx.admitted-native.v1 object",
            Self::Schema => "schema is not nv-stx.admitted-native.v1",
            Self::Generation => "config_generation is 0",
            Self::Digest => "a digest is not \"sha256:\" + 64 lowercase hex digits",
            Self::Path => "native_shim.path is not a plain absolute path",
            Self::Claim => {
                "an rdma_claims entry is not a canonical, bounded network-function claim"
            }
        })
    }
}

impl std::error::Error for DocumentError {}

/// Whether `p` is a plain absolute path: at most [`MAX_PATH_BYTES`] bytes, `/` then one or more `/`-separated names,
/// none empty, `.` or `..`, and no NUL. Checked on the text, since `Path::components` drops an inner `.`.
pub fn plain_absolute(p: &str) -> bool {
    let Some(rest) = p.strip_prefix('/') else {
        return false;
    };
    p.len() <= MAX_PATH_BYTES
        && !p.contains('\0')
        && rest
            .split('/')
            .all(|s| !s.is_empty() && s != "." && s != "..")
        && Path::new(p)
            .components()
            .skip(1)
            .all(|c| matches!(c, Component::Normal(_)))
}

impl AdmittedNative {
    /// The document for these facts, under [`SCHEMA`].
    pub fn new(selected: Sha256Text, config_generation: u64, native_shim: NativeShim) -> Self {
        Self {
            schema: SCHEMA.to_owned(),
            selected,
            config_generation,
            native_shim,
            rdma_claims: Vec::new(),
        }
    }

    /// The document with `claims` as its `rdma_claims` (each a `ResourceOwnerRef` on this node).
    #[must_use]
    pub fn with_rdma_claims<'a>(
        mut self,
        claims: impl IntoIterator<Item = &'a ResourceOwnerRef>,
    ) -> Self {
        self.rdma_claims = claims.into_iter().map(RdmaClaim::of).collect();
        self
    }

    /// The claims as `ResourceOwnerRef`s on `node` (the reader's own node), after [`Self::check`].
    ///
    /// # Errors
    /// [`DocumentError::Claim`].
    pub fn rdma_owner_refs(&self, node: NodeId) -> Result<Vec<ResourceOwnerRef>, DocumentError> {
        self.rdma_claims.iter().map(|c| c.owner_ref(node)).collect()
    }

    /// The rules serde does not express (module docs).
    ///
    /// # Errors
    /// [`DocumentError::Schema`], [`DocumentError::Generation`], [`DocumentError::Path`], [`DocumentError::Claim`].
    pub fn check(&self) -> Result<(), DocumentError> {
        if self.schema != SCHEMA {
            return Err(DocumentError::Schema);
        }
        if self.config_generation == 0 {
            return Err(DocumentError::Generation);
        }
        if !plain_absolute(&self.native_shim.path) {
            return Err(DocumentError::Path);
        }
        if self.rdma_claims.len() > MAX_RDMA_CLAIMS {
            return Err(DocumentError::Claim);
        }
        let mut seen = std::collections::BTreeSet::new();
        for c in &self.rdma_claims {
            c.fields()?;
            if !seen.insert(c.selector.as_str()) {
                return Err(DocumentError::Claim);
            }
        }
        Ok(())
    }

    /// The document's bytes (compact JSON, member order fixed by this type), after [`Self::check`].
    ///
    /// # Errors
    /// What [`Self::check`] refuses, or [`DocumentError::TooLarge`].
    pub fn encode(&self) -> Result<Vec<u8>, DocumentError> {
        self.check()?;
        let bytes = serde_json::to_vec(self).map_err(|_| DocumentError::Malformed)?;
        if bytes.len() > MAX_BYTES {
            return Err(DocumentError::TooLarge);
        }
        Ok(bytes)
    }
}

/// Parses and checks a document: the size bound first, then strict JSON (a repeated member at any depth is refused),
/// the closed shape, then [`AdmittedNative::check`].
///
/// # Errors
/// [`DocumentError`].
pub fn parse(bytes: &[u8]) -> Result<AdmittedNative, DocumentError> {
    if bytes.len() > MAX_BYTES {
        return Err(DocumentError::TooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| DocumentError::Malformed)?;
    let value = crate::strict_json::parse(text).map_err(|_| DocumentError::Malformed)?;
    let doc: AdmittedNative = serde_json::from_value(value).map_err(|e| {
        // a digest refusal is named as one; every other shape refusal is Malformed
        if e.to_string().contains(&DocumentError::Digest.to_string()) {
            DocumentError::Digest
        } else {
            DocumentError::Malformed
        }
    })?;
    doc.check()?;
    Ok(doc)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn hex(b: u8) -> String {
        format!("sha256:{}", format!("{b:02x}").repeat(32))
    }

    fn doc() -> Value {
        json!({
            "schema": SCHEMA,
            "selected": hex(0xa1),
            "config_generation": 3,
            "native_shim": {
                "path": "/var/lib/nv-stx/releases/native-deps/nvidia-shim/r1/lib/libnvstx_nvidia_shim.so.1",
                "sha256": hex(0xb2),
                "signature": "signed",
                "vendor_pins_digest": hex(0xc3)
            }
        })
    }

    fn bytes(v: &Value) -> Vec<u8> {
        serde_json::to_vec(v).unwrap()
    }

    /// ALLOW: the documented shape parses, every digest in its one form, and encodes back to the same document;
    /// `unsigned_development` is a value of the closed set.
    #[test]
    fn s413_a_document_round_trips() {
        let d = parse(&bytes(&doc())).unwrap();
        assert_eq!(d.selected, Sha256Text([0xa1; 32]));
        assert_eq!(d.config_generation, 3);
        assert_eq!(d.native_shim.sha256, Sha256Text([0xb2; 32]));
        assert_eq!(d.native_shim.vendor_pins_digest, Sha256Text([0xc3; 32]));
        assert_eq!(d.native_shim.signature, Signature::Signed);
        assert_eq!(parse(&d.encode().unwrap()).unwrap(), d);
        let mut v = doc();
        v["native_shim"]["signature"] = json!("unsigned_development");
        assert_eq!(
            parse(&bytes(&v)).unwrap().native_shim.signature,
            Signature::UnsignedDevelopment
        );
        assert_eq!(
            RELATIVE_PATH,
            format!("services/storage/{FILE_NAME}"),
            "the relative path names the file"
        );
    }

    /// DENY: an unknown member (top level or in native_shim), a missing member, a repeated member, an unknown or
    /// differently spelled signature, another schema, generation 0, every non-canonical digest form, a relative or
    /// dotted path and an oversize document are each refused, never defaulted.
    #[test]
    fn s413_every_shape_and_rule_refusal() {
        type Edit = fn(&mut Value);
        let malformed: [(&str, Edit); 7] = [
            ("unknown top member", |v| v["extra"] = json!(1)),
            ("unknown shim member", |v| {
                v["native_shim"]["extra"] = json!(1)
            }),
            ("missing member", |v| {
                v.as_object_mut().unwrap().remove("selected");
            }),
            ("unknown signature", |v| {
                v["native_shim"]["signature"] = json!("trusted")
            }),
            ("signature spelling", |v| {
                v["native_shim"]["signature"] = json!("Signed")
            }),
            ("generation type", |v| v["config_generation"] = json!("3")),
            ("negative generation", |v| {
                v["config_generation"] = json!(-1)
            }),
        ];
        for (what, edit) in malformed {
            let mut v = doc();
            edit(&mut v);
            assert_eq!(parse(&bytes(&v)), Err(DocumentError::Malformed), "{what}");
        }
        let mut v = doc();
        v["schema"] = json!("nv-stx.admitted-native.v2");
        assert_eq!(parse(&bytes(&v)), Err(DocumentError::Schema));
        let mut v = doc();
        v["config_generation"] = json!(0);
        assert_eq!(parse(&bytes(&v)), Err(DocumentError::Generation));
        for bad in [
            "a1".repeat(32),
            format!("sha256:{}", "A1".repeat(32)),
            format!("sha256:{}", "a1".repeat(31)),
            format!("SHA256:{}", "a1".repeat(32)),
            format!("sha256:{} ", "a1".repeat(32)),
        ] {
            for member in ["selected", "sha256", "vendor_pins_digest"] {
                let mut v = doc();
                if member == "selected" {
                    v[member] = json!(bad);
                } else {
                    v["native_shim"][member] = json!(bad);
                }
                assert_eq!(
                    parse(&bytes(&v)),
                    Err(DocumentError::Digest),
                    "{member} {bad}"
                );
            }
        }
        for p in [
            "lib/libnvstx_nvidia_shim.so.1",
            "/",
            "/var/lib/nv-stx/releases/native-deps/nvidia-shim/../x/lib/libnvstx_nvidia_shim.so.1",
            "/var/lib/./nv-stx/lib/libnvstx_nvidia_shim.so.1",
            "/var/lib/nv\0stx",
        ] {
            let mut v = doc();
            v["native_shim"]["path"] = json!(p);
            assert_eq!(parse(&bytes(&v)), Err(DocumentError::Path), "{p:?}");
        }
        let mut v = doc();
        v["native_shim"]["path"] = json!(format!("/{}", "a".repeat(MAX_BYTES)));
        assert_eq!(parse(&bytes(&v)), Err(DocumentError::TooLarge));
        // a repeated member is refused by the strict reader, whichever value comes last
        let text = String::from_utf8(bytes(&doc())).unwrap();
        let repeated = text.replacen(
            "\"config_generation\":3",
            "\"config_generation\":3,\"config_generation\":4",
            1,
        );
        assert_ne!(repeated, text);
        assert_eq!(parse(repeated.as_bytes()), Err(DocumentError::Malformed));
        assert_eq!(parse(b"\xff"), Err(DocumentError::Malformed));
        // encode refuses what parse refuses
        let mut d = parse(&bytes(&doc())).unwrap();
        d.config_generation = 0;
        assert_eq!(d.encode(), Err(DocumentError::Generation));
    }

    fn claim(bdf: &str) -> Value {
        json!({"selector": format!("fn/{bdf}"), "kind": "network-function", "owner": 3, "generation": 1,
               "delegation": [2, 1]})
    }

    fn node() -> NodeId {
        NodeId::from_bytes([7; 16]).unwrap()
    }

    /// ALLOW (S4.13 task 5): a document without `rdma_claims` parses with none and encodes byte for byte as before (no
    /// member written); one with claims round-trips, an owner's claim with a null delegation included, and each claim
    /// is the `ResourceOwnerRef` it was made from.
    #[test]
    fn s413_rdma_claims_round_trip_and_are_optional() {
        let old = bytes(&doc());
        let d = parse(&old).unwrap();
        assert!(d.rdma_claims.is_empty());
        let encoded: Value = serde_json::from_slice(&d.encode().unwrap()).unwrap();
        assert_eq!(
            encoded,
            doc(),
            "an old document is unchanged, member for member"
        );
        assert!(
            !String::from_utf8(d.encode().unwrap())
                .unwrap()
                .contains("rdma_claims")
        );
        let mut v = doc();
        let mut owned = claim("0000:03:00.1");
        owned["owner"] = json!(1);
        owned["delegation"] = Value::Null;
        v["rdma_claims"] = json!([claim("0000:03:00.0"), owned]);
        let d = parse(&bytes(&v)).unwrap();
        assert_eq!(parse(&d.encode().unwrap()).unwrap(), d);
        let refs = d.rdma_owner_refs(node()).unwrap();
        assert_eq!(refs.len(), 2);
        assert_eq!(refs[0].kind, PlatformResourceKind::NetworkFunction);
        assert_eq!(refs[0].resource.node, node());
        assert_eq!(refs[0].resource.selector.as_str(), "fn/0000:03:00.0");
        assert_eq!(refs[0].owner, OwnerId::PLATFORM_OS);
        assert_eq!(
            (refs[0].generation, refs[0].delegation),
            (1, Some((DelegationId(2), 1)))
        );
        assert_eq!((refs[1].owner, refs[1].delegation), (OwnerId::NV_STX, None));
        let again = AdmittedNative::new(d.selected, d.config_generation, d.native_shim.clone())
            .with_rdma_claims(&refs);
        assert_eq!(again, d, "a claim is the reference it was made from");
        // sixteen claims still fit the document bound
        let mut v = doc();
        v["rdma_claims"] = Value::Array(
            (0..16)
                .map(|i| claim(&format!("0000:{i:02x}:00.0")))
                .collect(),
        );
        assert_eq!(
            parse(&bytes(&v)).unwrap().rdma_claims.len(),
            MAX_RDMA_CLAIMS
        );
    }

    /// DENY (S4.13 task 5): an unknown or missing member inside a claim, another kind, a selector that is not a
    /// canonical `fn/` selector (a device name, upper-case hex, a queue selector), an owner that is no §3.2 ordinal, a
    /// generation, delegation id or version of 0, a repeated selector and more than sixteen claims are refused.
    #[test]
    fn s413_every_rdma_claim_refusal() {
        type Edit = fn(&mut Value);
        let malformed: [(&str, Edit); 5] = [
            ("unknown claim member", |c| c["rights"] = json!("use")),
            ("missing delegation", |c| {
                c.as_object_mut().unwrap().remove("delegation");
            }),
            ("other kind", |c| c["kind"] = json!("queue-allocation")),
            ("delegation shape", |c| c["delegation"] = json!([1])),
            ("owner type", |c| c["owner"] = json!("3")),
        ];
        for (what, edit) in malformed {
            let mut c = claim("0000:03:00.0");
            edit(&mut c);
            let mut v = doc();
            v["rdma_claims"] = json!([c]);
            assert_eq!(parse(&bytes(&v)), Err(DocumentError::Malformed), "{what}");
        }
        let refused: [(&str, Edit); 9] = [
            ("device name", |c| c["selector"] = json!("mlx5_0")),
            ("upper hex", |c| c["selector"] = json!("fn/0000:0A:00.0")),
            ("queue selector", |c| {
                c["selector"] = json!("q/fn/0000:03:00.0/rdma")
            }),
            ("owner 0", |c| c["owner"] = json!(0)),
            ("owner ffff", |c| c["owner"] = json!(0xFFFF)),
            ("owner wide", |c| c["owner"] = json!(0x1_0003)),
            ("generation 0", |c| c["generation"] = json!(0)),
            ("delegation id 0", |c| c["delegation"] = json!([0, 1])),
            ("delegation version 0", |c| c["delegation"] = json!([1, 0])),
        ];
        for (what, edit) in refused {
            let mut c = claim("0000:03:00.0");
            edit(&mut c);
            let mut v = doc();
            v["rdma_claims"] = json!([c]);
            assert_eq!(parse(&bytes(&v)), Err(DocumentError::Claim), "{what}");
        }
        let mut v = doc();
        v["rdma_claims"] = json!([claim("0000:03:00.0"), claim("0000:03:00.0")]);
        assert_eq!(
            parse(&bytes(&v)),
            Err(DocumentError::Claim),
            "repeated selector"
        );
        let mut v = doc();
        v["rdma_claims"] = Value::Array(
            (0..17)
                .map(|i| claim(&format!("0000:{i:02x}:00.0")))
                .collect(),
        );
        assert_eq!(
            parse(&bytes(&v)),
            Err(DocumentError::Claim),
            "over the bound"
        );
        // encode refuses what parse refuses
        let mut d = parse(&bytes(&doc())).unwrap();
        d.rdma_claims = vec![RdmaClaim {
            selector: "mlx5_0".to_owned(),
            kind: ClaimKind::NetworkFunction,
            owner: 3,
            generation: 1,
            delegation: None,
        }];
        assert_eq!(d.encode(), Err(DocumentError::Claim));
    }
}
