//! SEAM-03 §3.6 / SEAM-24 §3.3, §3.16 (S4.18 T5-2): the BackupRecord `0xB0` kind `0x08` ImportRecord body v1
//! (`schema_id` 0x034F, a pilot allocation in MD's `0x03xx` range, nv-stx 21 Nov 2026), keyed `(kind 0x08, import_id)`.
//!
//! One operator-directed import into this (the destination) namespace: the export it reads, the Destination row of this
//! namespace it reads it through, the destination kernel's `ImportAdmission` outcome (admitted, or refused with the
//! first failed check I1..I5 and its code), the verified manifest's object count and digest, the operator anchor's
//! fingerprint and the bucket mapping (I5). PR-A writes only `Admitted` and `Refused`, with `objects_published` 0; the
//! publication states are reserved for PR-B's PublishImport. Identifiers, codes and digests only: no key, secret or
//! object content (SEAM-24 INV-BAK-10). The tenant and namespace are the value header's (INV-MD-05).
//!
//! Decoding and encoding use [`super::publication::decode_body`] / [`super::publication::encode_body`]: wire decode,
//! the canonical re-encode check (R4), then [`Body::check`]; every refusal is `MD_VALUE_MALFORMED`.

use super::publication::{Body, bad, id};
use crate::error::MdCodecError;

/// `schema_id` of the ImportRecord body (pilot allocation).
pub const IMPORT_RECORD_SCHEMA_ID: u16 = 0x034F;
/// `schema_version` of the ImportRecord body.
pub const IMPORT_RECORD_SCHEMA_VERSION: u16 = 1;
/// `state`: admitted by `ImportAdmission` I1-I5; publication not started.
pub const STATE_ADMITTED: u32 = 1;
/// `state`: refused by `ImportAdmission`; `check` and `code` name why. Terminal.
pub const STATE_REFUSED: u32 = 2;
/// The most bucket mapping entries a record holds (the route's `bucket_mapping.maxItems`).
pub const MAX_MAPPING: usize = 64;
/// The longest SEAM-20 code name.
const MAX_CODE: usize = 64;

/// One operator bucket mapping entry (I5): a bucket the package holds, onto an existing bucket of this namespace.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ImportBucketMapping {
    /// The source bucket name, as the package names it.
    #[prost(string, tag = "1")]
    pub source_bucket: ::prost::alloc::string::String,
    /// The destination bucket name in this namespace.
    #[prost(string, tag = "2")]
    pub destination_bucket: ::prost::alloc::string::String,
    /// That bucket's `BucketId`, 16 B, read in the admission transaction.
    #[prost(bytes = "vec", tag = "3")]
    pub destination_bucket_id: Vec<u8>,
}

/// ImportRecord body v1, family `0xB0` kind `0x08`, keyed `(kind 0x08, import_id)`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ImportRecord {
    /// `ImportId` (SEAM-02 0x0085 `im`), 16 B; equal to the key's id.
    #[prost(bytes = "vec", tag = "1")]
    pub import_id: Vec<u8>,
    /// `ExportId` (SEAM-02 0x0084 `xp`), 16 B: the export package read.
    #[prost(bytes = "vec", tag = "2")]
    pub export_id: Vec<u8>,
    /// The MD `0x0E` Destination row of THIS namespace the package was read through, 16 B.
    #[prost(bytes = "vec", tag = "3")]
    pub dest_id: Vec<u8>,
    /// [`STATE_ADMITTED`] or [`STATE_REFUSED`].
    #[prost(uint32, tag = "4")]
    pub state: u32,
    /// 0 when admitted; 1..=5 (I1..I5), the first failed check, when refused.
    #[prost(uint32, tag = "5")]
    pub check: u32,
    /// The refusal's SEAM-20 code name; empty when admitted.
    #[prost(string, tag = "6")]
    pub code: ::prost::alloc::string::String,
    /// The verified manifest's object count (0 when the manifest did not verify).
    #[prost(uint64, tag = "7")]
    pub objects_total: u64,
    /// Objects published through PublishImport so far; 0 in PR-A; never above `objects_total`.
    #[prost(uint64, tag = "8")]
    pub objects_published: u64,
    /// The operator's mapping, at most [`MAX_MAPPING`] entries (empty for a refusal before I5).
    #[prost(message, repeated, tag = "9")]
    pub mapping: Vec<ImportBucketMapping>,
    /// SHA-256 of the stored manifest container (kind 12), 32 B.
    #[prost(bytes = "vec", tag = "10")]
    pub manifest_digest: Vec<u8>,
    /// SHA-256 of the operator-supplied source anchor SPKI (DER), 32 B (I2).
    #[prost(bytes = "vec", tag = "11")]
    pub anchor_spki_sha256: Vec<u8>,
}

fn code_ok(c: &str) -> bool {
    let b = c.as_bytes();
    !b.is_empty()
        && b.len() <= MAX_CODE
        && b[0].is_ascii_uppercase()
        && b.iter()
            .all(|x| x.is_ascii_uppercase() || x.is_ascii_digit() || *x == b'_')
}

impl Body for ImportRecord {
    const SCHEMA_ID: u16 = IMPORT_RECORD_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        id(
            &self.import_id,
            "import import_id is not a 16-byte non-zero id",
        )?;
        id(
            &self.export_id,
            "import export_id is not a 16-byte non-zero id",
        )?;
        id(&self.dest_id, "import dest_id is not a 16-byte non-zero id")?;
        match self.state {
            STATE_ADMITTED => {
                if self.check != 0 || !self.code.is_empty() {
                    return Err(bad("an admitted import names a check or a code"));
                }
                if self.mapping.is_empty() {
                    return Err(bad("an admitted import has no bucket mapping"));
                }
            }
            STATE_REFUSED => {
                if !(1..=5).contains(&self.check) || !code_ok(&self.code) {
                    return Err(bad(
                        "a refused import does not name its check (1..=5) and code",
                    ));
                }
                if self.objects_published != 0 {
                    return Err(bad("a refused import published objects"));
                }
            }
            _ => return Err(bad("import state is not admitted or refused")),
        }
        if self.objects_published > self.objects_total {
            return Err(bad("import objects_published exceeds objects_total"));
        }
        if self.mapping.len() > MAX_MAPPING {
            return Err(bad("import bucket mapping has more than 64 entries"));
        }
        for m in &self.mapping {
            if m.source_bucket.is_empty() || m.destination_bucket.is_empty() {
                return Err(bad("import bucket mapping names an empty bucket"));
            }
            id(
                &m.destination_bucket_id,
                "import mapping destination_bucket_id is not a 16-byte non-zero id",
            )?;
        }
        if self.manifest_digest.len() != 32 {
            return Err(bad("import manifest_digest is not 32 bytes"));
        }
        if self.anchor_spki_sha256.len() != 32 {
            return Err(bad("import anchor_spki_sha256 is not 32 bytes"));
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "backup_import_tests.rs"]
mod tests;
