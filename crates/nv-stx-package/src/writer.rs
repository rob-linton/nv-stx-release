//! `.nvx` v1 writer for off-card producers (`cargo xtask dist`, `nv-stx-plugin pack`).
//!
//! Two passes over each file source, so no file is held in memory: the first pass hashes and sizes it (the manifest,
//! which carries every digest, comes before the files), the second copies it into the archive. Files are written with
//! `encoding = none`. Signing is a separate step (SEAM-19 §3.15): [`ArtifactWriter::release_statement_payload`] and
//! [`crate::dsse::pae`] give the signer its input, and the finished envelopes are passed to
//! [`ArtifactWriter::write_to`]. No key ever enters the writer.

use crate::digest::{ArtifactDigest, Hasher, Sha256Bytes, artifact_digest, hex};
use crate::dsse::{RELEASE_STATEMENT_SCHEMA, ReleaseStatement};
use crate::json::jcs;
use crate::manifest::{
    ArtifactManifest, Encoding, FileEntry, FileMode, MAX_ARTIFACT_BYTES, MAX_FILES,
};
use crate::tar::{path_ok, write_end, write_header, write_padding};
use crate::verify::{MAX_ENVELOPE_BYTES, MAX_ENVELOPES, MAX_MANIFEST_BYTES};
use std::collections::HashSet;
use std::io::{self, Read, Write};

/// A file the writer can read twice.
pub trait FileSource {
    /// Opens a fresh reader over the whole file.
    fn open(&self) -> io::Result<Box<dyn Read + '_>>;
}

impl FileSource for Vec<u8> {
    fn open(&self) -> io::Result<Box<dyn Read + '_>> {
        Ok(Box::new(self.as_slice()))
    }
}

impl FileSource for &[u8] {
    fn open(&self) -> io::Result<Box<dyn Read + '_>> {
        Ok(Box::new(*self))
    }
}

/// One file to package.
pub struct WriterFile<'a> {
    pub path: String,
    pub mode: FileMode,
    pub source: &'a dyn FileSource,
}

/// Why an artifact could not be written.
#[derive(Debug)]
pub enum WriteError {
    /// The manifest or file set violates the contract.
    Invalid(String),
    Io(io::Error),
}

impl From<io::Error> for WriteError {
    fn from(e: io::Error) -> Self {
        WriteError::Io(e)
    }
}

impl std::fmt::Display for WriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WriteError::Invalid(s) => write!(f, "invalid artifact: {s}"),
            WriteError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for WriteError {}

fn invalid<T>(s: impl Into<String>) -> Result<T, WriteError> {
    Err(WriteError::Invalid(s.into()))
}

fn hash_source(src: &dyn FileSource) -> io::Result<(u64, Sha256Bytes)> {
    let mut r = src.open()?;
    let mut h = Hasher::new();
    let mut buf = vec![0u8; 64 << 10];
    let mut n_total: u64 = 0;
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(buf.get(..n).unwrap_or(&[]));
        n_total = n_total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
    }
    Ok((n_total, h.finish()))
}

/// A prepared artifact: the manifest is final and its digest known; the files are written by [`Self::write_to`].
pub struct ArtifactWriter<'a> {
    manifest: ArtifactManifest,
    manifest_bytes: Vec<u8>,
    digest: ArtifactDigest,
    files: Vec<WriterFile<'a>>,
}

impl<'a> ArtifactWriter<'a> {
    /// Fills `files` and `total_size_bytes` of `template` from the sources (first pass) and fixes the manifest.
    /// `template.files` must be empty; every other field is the producer's.
    pub fn new(
        mut template: ArtifactManifest,
        files: Vec<WriterFile<'a>>,
    ) -> Result<Self, WriteError> {
        if !template.files.is_empty() {
            return invalid("template.files must be empty; the writer computes the file table");
        }
        if files.is_empty() || files.len() > MAX_FILES {
            return invalid("1..=4096 files required");
        }
        let mut seen = HashSet::new();
        let mut total: u64 = 0;
        for f in &files {
            if !path_ok(&f.path)
                || f.path == "nvx-layout"
                || f.path == "manifest.json"
                || f.path.starts_with("signatures/")
            {
                return invalid(format!("file path {:?} not allowed", f.path));
            }
            if !seen.insert(f.path.as_str()) {
                return invalid(format!("duplicate file {:?}", f.path));
            }
            let (size, sha) = hash_source(f.source)?;
            if size > MAX_ARTIFACT_BYTES {
                return invalid(format!("{} is larger than 2 GiB", f.path));
            }
            total = total
                .checked_add(size)
                .ok_or_else(|| WriteError::Invalid("total size overflow".into()))?;
            template.files.push(FileEntry {
                path: f.path.clone(),
                size,
                sha256: hex(&sha),
                mode: f.mode,
                encoding: Encoding::None,
                stored_size: None,
                stored_sha256: None,
            });
        }
        if total > MAX_ARTIFACT_BYTES {
            return invalid("total size above 2 GiB");
        }
        template.total_size_bytes = total;
        template
            .validate_schema()
            .and_then(|()| template.validate_references())
            .map_err(WriteError::Invalid)?;
        for r in &template.build.records {
            if template
                .files
                .iter()
                .any(|f| f.path == r.path && f.size > crate::verify::MAX_BUILD_RECORD_BYTES)
            {
                return invalid(format!("build record {} is larger than 64 KiB", r.path));
            }
        }
        let value =
            serde_json::to_value(&template).map_err(|e| WriteError::Invalid(e.to_string()))?;
        let manifest_bytes = jcs(&value).map_err(WriteError::Invalid)?;
        if u64::try_from(manifest_bytes.len()).unwrap_or(u64::MAX) > MAX_MANIFEST_BYTES {
            return invalid("manifest.json larger than 1 MiB");
        }
        let digest = artifact_digest(&manifest_bytes);
        Ok(ArtifactWriter {
            manifest: template,
            manifest_bytes,
            digest,
            files,
        })
    }

    /// The artifact digest (SHA-256 of the `manifest.json` bytes).
    pub fn artifact_digest(&self) -> ArtifactDigest {
        self.digest
    }

    /// The final manifest.
    pub fn manifest(&self) -> &ArtifactManifest {
        &self.manifest
    }

    /// The JCS `manifest.json` bytes.
    pub fn manifest_bytes(&self) -> &[u8] {
        &self.manifest_bytes
    }

    /// JCS bytes of the release statement a publisher signs for this artifact (SEAM-19 §3.15).
    pub fn release_statement_payload(&self) -> Result<Vec<u8>, WriteError> {
        let m = &self.manifest;
        let st = ReleaseStatement {
            schema: RELEASE_STATEMENT_SCHEMA.into(),
            artifact_digest: self.digest.to_string(),
            artifact_kind: m.artifact_kind,
            name: m.name.clone(),
            version: m.version.clone(),
            security_version: m.security_version,
            release_id: m.release_id.clone(),
        };
        let v = serde_json::to_value(&st).map_err(|e| WriteError::Invalid(e.to_string()))?;
        jcs(&v).map_err(WriteError::Invalid)
    }

    /// Writes the archive (second pass over the sources), then the envelopes as `signatures/NNN.dsse.json`.
    pub fn write_to<W: Write>(&self, w: &mut W, envelopes: &[Vec<u8>]) -> Result<(), WriteError> {
        if envelopes.len() > MAX_ENVELOPES {
            return invalid("at most 16 envelopes");
        }
        if envelopes
            .iter()
            .any(|e| u64::try_from(e.len()).unwrap_or(u64::MAX) > MAX_ENVELOPE_BYTES)
        {
            return invalid("an envelope is larger than 64 KiB");
        }
        let entry = |w: &mut W, path: &str, data: &[u8]| -> io::Result<()> {
            let n = u64::try_from(data.len()).unwrap_or(u64::MAX);
            write_header(w, path, n)?;
            w.write_all(data)?;
            write_padding(w, n)
        };
        entry(w, "nvx-layout", b"nvx 1\n")?;
        entry(w, "manifest.json", &self.manifest_bytes)?;
        for (f, listed) in self.files.iter().zip(&self.manifest.files) {
            write_header(w, &f.path, listed.size)?;
            let mut r = f.source.open()?;
            let copied = io::copy(&mut r, w)?;
            if copied != listed.size {
                return invalid(format!("{} changed size between the two passes", f.path));
            }
            write_padding(w, listed.size)?;
        }
        for (i, e) in envelopes.iter().enumerate() {
            entry(w, &format!("signatures/{i:03}.dsse.json"), e)?;
        }
        write_end(w)?;
        Ok(())
    }
}
