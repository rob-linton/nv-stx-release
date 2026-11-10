//! The `package_source` family of the console store (`0xC012`; WP-D3-29 task 2 slice 1, nv-stx3's SEAM-23 rulings
//! D329s-R1..R9 of 8 November 2026): one record per configured package source (SEAM-23 §3.16.1 `PackageSource`, `po`),
//! upserted by `po`, JSON (serde, `deny_unknown_fields`).
//!
//! - The record holds the validated document, the revision and the creation time. `credential_ref` is the NAME of an
//!   operator-placed file under `<state>/sources/credentials/`, never a secret value; it is write-only (R3): no view,
//!   log or audit record carries it.
//! - A delete writes a tombstone (`deleted`), so a deleted `po` stays gone after a replay.

use serde::{Deserialize, Serialize};

use super::Enrollment;

/// A source's kind (§3.16.1 `SourceKind`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SourceKind {
    /// An OCI distribution registry.
    OciRegistry,
    /// A plain HTTPS directory.
    HttpsDirectory,
}

/// A write-only credential reference: a file name beneath `<state>/sources/credentials/`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CredentialRef {
    /// The file's name (`^[a-z0-9][a-z0-9._-]{0,62}$`).
    pub(crate) file: String,
}

impl std::fmt::Debug for CredentialRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // SEAM-17 INV-MGT-13: write-only, so not even a debug print names it
        f.write_str("CredentialRef(..)")
    }
}

/// One package source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PackageSource {
    /// `po_…`.
    pub(crate) id: String,
    pub(crate) kind: SourceKind,
    /// `https://<host>[:port][/path]`, the host one of `allowed_hosts`.
    pub(crate) base_url: String,
    /// Exact lowercase DNS names; redirects stay within them (the fetch is a later slice).
    pub(crate) allowed_hosts: Vec<String>,
    pub(crate) max_redirects: u8,
    pub(crate) max_artifact_bytes: u64,
    pub(crate) max_concurrent_downloads: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) bandwidth_limit_bytes_per_s: Option<u64>,
    /// `system`, or `ca_file:<name>` for a CA file beneath `<state>/sources/trust/` (slice 2, R3). On the wire (the
    /// journal's JSON) the string `"system"` or the object `{"ca_file": "<name>"}`, so records written before slice 2
    /// decode unchanged ([`trust_wire`]).
    #[serde(with = "trust_wire")]
    pub(crate) tls_trust: String,
    /// The write-only credential reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) credential_ref: Option<CredentialRef>,
    /// The record's revision for `If-Match` (`"r<n>"`), 1 at creation.
    pub(crate) revision: u64,
    /// Unix milliseconds (the console's system clock).
    pub(crate) created_unix_ms: u64,
    /// The tombstone: the source was deleted. Left out of the JSON while false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) deleted: bool,
}

impl Enrollment {
    /// The live (not deleted) source `po`.
    pub(crate) fn package_source(&self, po: &str) -> Option<&PackageSource> {
        self.package_sources
            .iter()
            .find(|s| s.id == po && !s.deleted)
    }

    /// The live sources.
    pub(crate) fn live_package_sources(&self) -> impl Iterator<Item = &PackageSource> {
        self.package_sources.iter().filter(|s| !s.deleted)
    }
}

/// The in-memory prefix of a CA-file trust (a trust name never holds `:`).
pub(crate) const CA_FILE_PREFIX: &str = "ca_file:";

/// The CA file name of a stored `tls_trust`, `None` for `system`.
pub(crate) fn ca_file(tls_trust: &str) -> Option<&str> {
    tls_trust.strip_prefix(CA_FILE_PREFIX)
}

/// `tls_trust`'s JSON: `"system"` stays a string; `ca_file:<n>` is the object `{"ca_file": "<n>"}`.
pub(crate) mod trust_wire {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct CaFile {
        ca_file: String,
    }

    #[derive(Serialize, Deserialize)]
    #[serde(untagged)]
    enum Wire {
        Named(String),
        CaFile(CaFile),
    }

    pub(crate) fn serialize<S: Serializer>(v: &str, s: S) -> Result<S::Ok, S::Error> {
        match super::ca_file(v) {
            Some(n) => Wire::CaFile(CaFile {
                ca_file: n.to_owned(),
            }),
            None => Wire::Named(v.to_owned()),
        }
        .serialize(s)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
        Ok(match Wire::deserialize(d)? {
            Wire::Named(n) => n,
            Wire::CaFile(c) => format!("{}{}", super::CA_FILE_PREFIX, c.ca_file),
        })
    }
}

/// Upserts `s` into `sources` (by `po`).
pub(super) fn apply(sources: &mut Vec<PackageSource>, s: PackageSource) {
    if let Some(slot) = sources.iter_mut().find(|x| x.id == s.id) {
        *slot = s;
    } else {
        sources.push(s);
    }
}
