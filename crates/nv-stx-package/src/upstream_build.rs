//! The interim upstream build record of a `third-party-runtime` entrypoint (OQ-D0-17 (B) slice 2; SEAM-19 §3.14
//! `build` row, OD-DEP-30 open).
//!
//! SEAM-01's `build-record.v1` is cargo-shaped (`toolchain.rustc`, `lockfile_sha256`) and cannot describe a binary taken
//! from an upstream release, and SEAM-01's sibling upstream-build record (OD-DEP-30 (a)) does not exist yet. Until it
//! does, such an entrypoint carries no `build.records[]` entry (SEAM-19 §3.14) and this record instead: one package-data
//! file at [`UPSTREAM_BUILD_PATH`], `0444`, naming where the binary came from and what it is, by digest only:
//!
//! | Field | Rule |
//! |---|---|
//! | `schema` | exactly [`UPSTREAM_BUILD_SCHEMA`] |
//! | `component`, `version` | the upstream component and its release tag (`tikv`, `v8.5.8`), 1..=64 bytes of `[a-z0-9.+-]` |
//! | `upstream_url` | the `https://` URL of the release tarball, at most 512 bytes, no whitespace |
//! | `tarball_sha256`, `tarball_bytes` | the tarball's SHA-256 (64 lowercase hex) and length, as pinned |
//! | `entrypoint` | the manifest path of the binary taken from the tarball (`bin/tikv-server`) |
//! | `binary_sha256` | that binary's SHA-256 (64 lowercase hex), as pinned |
//!
//! Every field is required and an unknown one is refused (a later field is a new schema string). It is never a fake
//! cargo record: it holds no toolchain, lockfile or source-tree claim. [`UpstreamBuild::bind`] is the binding a reader
//! holds it to, the third-party counterpart of INV-DEP-51's: the record's binary digest is the entrypoint's
//! `files[].sha256`. The `cargo xtask package-runtime` packer writes it and `nv-stx-helper`'s InstallRelease reads it.

use crate::digest::parse_hex64;
use crate::json::{jcs, parse_strict};
use crate::manifest::{ArtifactKind, ArtifactManifest, FileMode};
use crate::tar::path_ok;
use serde::{Deserialize, Serialize};

/// The record's `schema` string.
pub const UPSTREAM_BUILD_SCHEMA: &str = "nv-stx.upstream-build.interim.v1";

/// Where the record sits in a `third-party-runtime` release.
pub const UPSTREAM_BUILD_PATH: &str = "share/upstream-build.json";

/// The largest record a reader accepts.
pub const MAX_UPSTREAM_BUILD_BYTES: u64 = 4096;

/// The record (module doc).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamBuild {
    pub schema: String,
    pub component: String,
    pub version: String,
    pub upstream_url: String,
    pub tarball_sha256: String,
    pub tarball_bytes: u64,
    pub entrypoint: String,
    pub binary_sha256: String,
}

/// `[a-z0-9.+-]`, 1..=64 bytes.
fn label_ok(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b".+-".contains(&c))
}

impl UpstreamBuild {
    /// The field rules of the module doc.
    ///
    /// # Errors
    /// The first field that breaks its rule.
    pub fn validate(&self) -> Result<(), String> {
        let bad = |f: &str| {
            Err(format!(
                "upstream build record: {f} does not match its rule"
            ))
        };
        if self.schema != UPSTREAM_BUILD_SCHEMA {
            return bad("schema");
        }
        if !label_ok(&self.component) {
            return bad("component");
        }
        if !label_ok(&self.version) {
            return bad("version");
        }
        let url_ok = self.upstream_url.len() <= 512
            && self
                .upstream_url
                .strip_prefix("https://")
                .is_some_and(|rest| !rest.is_empty())
            && self.upstream_url.bytes().all(|c| c.is_ascii_graphic());
        if !url_ok {
            return bad("upstream_url");
        }
        if parse_hex64(&self.tarball_sha256).is_none() {
            return bad("tarball_sha256");
        }
        if self.tarball_bytes == 0 || self.tarball_bytes > crate::json::MAX_SAFE_INTEGER {
            return bad("tarball_bytes");
        }
        if !path_ok(&self.entrypoint) {
            return bad("entrypoint");
        }
        if parse_hex64(&self.binary_sha256).is_none() {
            return bad("binary_sha256");
        }
        Ok(())
    }

    /// Parses and validates the record's bytes: strict I-JSON (no duplicate key, no `null`), every field present, no
    /// unknown field, the field rules.
    ///
    /// # Errors
    /// The parse or rule failure.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if len > MAX_UPSTREAM_BUILD_BYTES {
            return Err(format!(
                "upstream build record: {len} bytes, above {MAX_UPSTREAM_BUILD_BYTES}"
            ));
        }
        let v = parse_strict(bytes, false).map_err(|e| format!("upstream build record: {e}"))?;
        let r: Self =
            serde_json::from_value(v).map_err(|e| format!("upstream build record: {e}"))?;
        r.validate()?;
        Ok(r)
    }

    /// The record's canonical (RFC 8785) bytes, after [`UpstreamBuild::validate`].
    ///
    /// # Errors
    /// A rule failure.
    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        self.validate()?;
        let v = serde_json::to_value(self).map_err(|e| e.to_string())?;
        jcs(&v)
    }

    /// The binding to `m` (module doc): `m` is a `third-party-runtime` release with exactly one entrypoint, at this
    /// record's `entrypoint`, listed `0555` with this record's `binary_sha256`, and it lists the record itself `0444`
    /// at [`UPSTREAM_BUILD_PATH`]. It reads only the manifest; the caller hashes the bytes against `files[]`.
    ///
    /// # Errors
    /// What does not bind.
    pub fn bind(&self, m: &ArtifactManifest) -> Result<(), String> {
        if m.artifact_kind != ArtifactKind::ThirdPartyRuntime {
            return Err(format!(
                "an upstream build record binds only a third-party-runtime release, not {}",
                m.artifact_kind.as_str()
            ));
        }
        let [e] = m.entrypoints.as_slice() else {
            return Err(format!(
                "a third-party-runtime release lists exactly one entrypoint, not {}",
                m.entrypoints.len()
            ));
        };
        if e.path != self.entrypoint {
            return Err(format!(
                "the upstream build record names {}, but the entrypoint is {}",
                self.entrypoint, e.path
            ));
        }
        let listed = |p: &str| m.files.iter().find(|f| f.path == p);
        let Some(bin) = listed(&e.path).filter(|f| f.mode == FileMode::Executable) else {
            return Err(format!("{} is not listed 0555", e.path));
        };
        // SEAM-19 OD-DEP-30: the interim binding, as INV-DEP-51's for a Rust record: the recorded binary is the entrypoint
        if bin.sha256 != self.binary_sha256 {
            return Err(format!(
                "binary digest differs from entrypoint {}: the upstream build record names {}, the manifest lists {}",
                e.path, self.binary_sha256, bin.sha256
            ));
        }
        if listed(UPSTREAM_BUILD_PATH).is_none_or(|f| f.mode != FileMode::ReadOnly) {
            return Err(format!("{UPSTREAM_BUILD_PATH} is not listed 0444"));
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)] // test module; SEAM-01 §3.11
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn good() -> UpstreamBuild {
        UpstreamBuild {
            schema: UPSTREAM_BUILD_SCHEMA.into(),
            component: "tikv".into(),
            version: "v8.5.8".into(),
            upstream_url: "https://tiup-mirrors.pingcap.com/tikv-v8.5.8-linux-arm64.tar.gz".into(),
            tarball_sha256: "24".repeat(32),
            tarball_bytes: 421_225_932,
            entrypoint: "bin/tikv-server".into(),
            binary_sha256: "16".repeat(32),
        }
    }

    /// ALLOW: the canonical bytes parse back to the same record. DENY: each field rule, an unknown field, a missing
    /// field, a duplicate key, a `null` and an oversize record.
    #[test]
    fn the_record_round_trips_and_each_rule_refuses() {
        let r = good();
        assert_eq!(UpstreamBuild::parse(&r.to_bytes().unwrap()), Ok(r.clone()));
        let edits: [(&str, Value); 9] = [
            ("schema", json!("nv-stx.upstream-build.v2")),
            ("component", json!("TiKV")),
            ("version", json!("")),
            (
                "upstream_url",
                json!("http://tiup-mirrors.pingcap.com/x.tar.gz"),
            ),
            ("upstream_url", json!("https://a b")),
            ("tarball_sha256", json!("AB".repeat(32))),
            ("tarball_bytes", json!(0)),
            ("entrypoint", json!("../bin/tikv-server")),
            ("binary_sha256", json!("ab")),
        ];
        for (k, v) in edits {
            let mut j = serde_json::to_value(&r).unwrap();
            j[k] = v.clone();
            let e = UpstreamBuild::parse(&serde_json::to_vec(&j).unwrap()).unwrap_err();
            assert!(e.contains("upstream build record"), "{k}={v}: {e}");
        }
        let mut j = serde_json::to_value(&r).unwrap();
        j["toolchain_rustc"] = json!("rustc 1.95.0");
        assert!(UpstreamBuild::parse(&serde_json::to_vec(&j).unwrap()).is_err());
        let mut j = serde_json::to_value(&r).unwrap();
        j.as_object_mut().unwrap().remove("binary_sha256");
        assert!(UpstreamBuild::parse(&serde_json::to_vec(&j).unwrap()).is_err());
        let mut j = serde_json::to_value(&r).unwrap();
        j["component"] = Value::Null;
        assert!(UpstreamBuild::parse(&serde_json::to_vec(&j).unwrap()).is_err());
        let dup = br#"{"schema":"a","schema":"b"}"#;
        assert!(UpstreamBuild::parse(dup).is_err());
        let mut big = r.to_bytes().unwrap();
        big.resize(usize::try_from(MAX_UPSTREAM_BUILD_BYTES).unwrap() + 1, b' ');
        assert!(UpstreamBuild::parse(&big).unwrap_err().contains("above"));
    }
}
