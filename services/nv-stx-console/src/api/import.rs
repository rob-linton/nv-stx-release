//! `POST /v1/system/plugin-packages`, import by reference (WP-D3-29 task 2 slice 2; SEAM-23 §3.16.2 and the §11 row
//! `S/plugin-packages` under `console:packages.import`; nv-stx3's owner rulings D329f-R1..R10 of 8 November 2026, R5
//! the SEAM-12 owner's): the console fetches one `.nvx` from a registered `https_directory` source, checks its size and
//! identity, and stages it. Slice 3b moves it into the package cache (below).
//!
//! - Body (`deny_unknown_fields`): `source_id` (`po_…`), `reference` (a file name, `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`
//!   without `..`), `expected_artifact_digest` (`sha256:` + 64 lowercase hex) and an optional `expected_size`. A
//!   malformed body is `ERR_MALFORMED_MESSAGE`; an unknown or deleted source the concealed 404.
//! - `grants::admit` runs before any lookup. An `oci_registry` source and a `"system"`-trust source are
//!   `ERR_FEATURE_DISABLED` (no OS trust store, SEAM-01 INV-WS-53), with no dial.
//! - Use-time checks, each refusing with no dial: the base URL's host rules again; the source's concurrent-download
//!   budget; the CA file through the slice-1 walk, parsed as PEM certificates; the credential file through the same
//!   walk, read through the walked fd (at most 4 KiB, its first line trimmed, an empty line refused). The credential
//!   goes out only as `Authorization: Bearer <line>` (interim, OD-CON-13 open) and is never logged, echoed or written.
//! - The dial is `nv_stx_net::egress::connect` under an E-18 grant for the URL's host and port, judged by the console's
//!   `EgressPolicy` (production in `main`, always); TLS is `nv_stx_net::tls::client_config(tls.external, ca)`.
//! - [`http`] sends one `GET` and streams exactly `Content-Length` bytes into `<state>/sources/staging/<random>.part`
//!   (0600 in a 0700 directory) while hashing them. Then the artifact digest is computed from the staged container's
//!   `manifest.json` entry with `nv_stx_package::artifact_digest` and compared; a match stays under its own random
//!   name (one import's file is never another's) and the directory is fsynced. Any failure removes the part file, and console start removes leftover `*.part` files.
//! - Refusal codes (existing only): egress, host, redirect, size, budget and source or trust policy
//!   `CON_IMPORT_SOURCE_POLICY`; a network, TLS transport or HTTP failure `CON_IMPORT_UNAVAILABLE`; a manifest digest
//!   that is not the expected one `DEP_ARTIFACT_DIGEST_MISMATCH`, a container whose first two entries are malformed
//!   `DEP_ARTIFACT_LAYOUT_INVALID` (SEAM-19 §3.15 step 2 and step 4's codes).
//! - One audit record per import that reached the dial step: `con.package.imported`, `cached:<digest>` or
//!   `failed:<code>`. Never the credential, the URL path's secret or the CA contents.
//!
//! Slice 3a (nv-stx3's rulings D329g-R1..R8 of 8 November 2026) makes the import an operation (SEAM-23 §3.16.2):
//! - Before the answer, only `admit`, the body parse and the cheap policy checks run: a malformed body is
//!   `ERR_MALFORMED_MESSAGE`, an unknown source the concealed 404, an `oci_registry` or `"system"`-trust source
//!   `ERR_FEATURE_DISABLED`. A request that passes them is recorded as a `pending` operation (`0xC015`, durable alone
//!   in its batch) and answered **202** with the operation's view ([`super::operations`]).
//! - Everything else above (the use-time walks, the budget, the dial, staging) runs in a detached task that does not
//!   depend on the request's connection; a refusal there is the operation's `failure.code`. The per-source slot is
//!   taken when the task starts. The terminal state is written in one batch with the audit record.
//! - An optional `Idempotency-Key` (16-128 visible ASCII bytes, kept only as its SHA-256): the same key from the same
//!   principal with the same body answers the same operation and starts nothing; another body is
//!   `ERR_IDEMPOTENCY_KEY_REUSED`. No key is a new operation every time.
//!
//! Slice 3b (nv-stx3's rulings D329h-R1..R8 of 8 November 2026) ends an import in the console cache (SEAM-23 §3.16.2
//! Verifying → Cached | Failed):
//! - The staged file is prechecked exactly as an upload ([`packages::verify`], SEAM-19 steps 2-14 through
//!   `verify_target_independent`; `Development` on a PDK-role console, else `Production` under the stored `S/trust`
//!   policy while it is fresh, [`packages::precheck_trust`]), with
//!   no release binding: an import names a digest only. A refusal fails the operation with the upload path's code
//!   (`DEP_*`, `CON_UNSIGNED_REJECTED` in production for an unsigned or `development_only` artifact,
//!   `DEP_ARTIFACT_LAYOUT_INVALID`); the staged file is removed and no entry is written.
//! - A pass commits through [`packages::cache_with`], the upload path's own commit: the capacity check (entries plus
//!   live reservations plus this size within OD-CON-17's 20 GiB, else `ERR_LIMIT_EXCEEDED`), then under `cache_lock`
//!   the file fsynced, renamed to `packages/cache/<hex>.nvx` and the directory fsynced, then ONE batch: the `0xC00D`
//!   entry (`source: "import"`, `uploaded_by` the owner), the terminal `cached` record and the `cached:<digest>` audit.
//!   A digest already cached with its file keeps its entry and bytes; the batch then holds only the record and audit.
//! - The operation's `result` adds the entry's `kind`, `package_id`, `release_id`, `version`, `signature_status` and
//!   `provenance_status`.
//! - A precheck is never authority: every card re-verifies under its own policy (SEAM-23 INV-CON-20).

use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_auth::session::VerifiedSession;
use nv_stx_errors::{ErrorCode, auz, con, dep, err};
use nv_stx_mgmt_api::operation::{MAX_IDEMPOTENCY_KEY_BYTES, MIN_IDEMPOTENCY_KEY_BYTES};
use nv_stx_net::egress::{
    Destination, EgressGrant, EgressOwner, EgressPurpose, ServerIdentity, Target, connect,
};
use nv_stx_net::error::NetError;
use nv_stx_net::plane::NetworkPlane;
use nv_stx_net::tls::{ClientTlsPolicy, client_config};
use nv_stx_types::ArtifactDigest;
use nv_stx_types::generation::ConfigGeneration;
use nv_stx_types::id::{OperationId, PackageSourceId};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use serde::{Deserialize, Serialize};

use super::enroll::{json, now_ms, parse};
use super::grants::admit;
use super::operations::{clear_live, set_live, view};
use super::packages::{self, Expected, NotCached};
use super::sources::{SOURCES_DIR, base_url_host, open_credential, open_trust};
use super::{Answer, Console, entropy};
use crate::store::import_op::{self, Created, ImportOperation, ImportResult, ImportState};
use crate::store::sources::{PackageSource, SourceKind, ca_file};
use crate::store::{AuditRecord, CacheEntry, Enrollment, ROLE_PDK, Rec};

#[cfg(test)]
pub(crate) mod cache_tests;
pub(crate) mod http;

/// The collection (SEAM-23 §11 `S/plugin-packages`).
pub(crate) const PLUGIN_PACKAGES_PATH: &str = "/v1/system/plugin-packages";
/// The audit kind of an import that reached the dial step. Interim: written through the console store's `0xC00C`
/// audit family until the console's SEAM-18 C1 path exists; reserved as kind 0x000B0016 for that move, with no
/// `audit-kinds.v1.yaml` row yet (R9).
pub(crate) const AUDIT_PACKAGE_IMPORTED: &str = "con.package.imported";
/// Its shared audit action code.
pub(crate) const AUDIT_PACKAGE_IMPORTED_ACTION: u16 = 37;
/// `<state>/sources/staging`, where fetched artifacts wait for slice 3's cache.
pub(crate) const STAGING_DIR: &str = "staging";
/// The most credential bytes read (R4).
const MAX_CREDENTIAL_BYTES: u64 = 4096;
/// The most CA file bytes read.
const MAX_TRUST_BYTES: u64 = 64 * 1024;

/// The request body (R1). Serialized in this field order, it is the canonical form an Idempotency-Key binds.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ImportRequest {
    source_id: String,
    reference: String,
    expected_artifact_digest: String,
    #[serde(default)]
    expected_size: Option<u64>,
}

/// A staged import: its digest, size and staged file.
struct Imported {
    digest: ArtifactDigest,
    size: u64,
    staged: PathBuf,
}

/// How an import's cache step ended.
enum Settled {
    /// The entry, the `cached` record and the audit were committed in one batch (the record).
    Cached(Box<ImportOperation>),
    /// Refused before any record was written: the code to fail the operation with.
    Refused(String),
    /// The store did not take the batch; the record stays `pending` until the next open's sweep.
    Unrecorded,
}

/// R2: a reference is one file name, never a path.
pub(crate) fn reference_ok(r: &str) -> bool {
    let b = r.as_bytes();
    (1..=128).contains(&b.len())
        && b.first().is_some_and(u8::is_ascii_alphanumeric)
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
        && !r.contains("..")
}

/// The live downloads per source (R7's in-memory semaphore, a try-acquire: one over the budget is refused).
static ACTIVE: LazyLock<Mutex<HashMap<String, u8>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// One held download slot of a source, released on drop.
struct Slot(String);

impl Slot {
    fn take(po: &str, max: u8) -> Option<Self> {
        let mut m = ACTIVE.lock().ok()?;
        let n = m.entry(po.to_owned()).or_insert(0);
        if *n >= max {
            return None;
        }
        *n = n.saturating_add(1);
        Some(Self(po.to_owned()))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Ok(mut m) = ACTIVE.lock()
            && let Some(n) = m.get_mut(&self.0)
        {
            *n = n.saturating_sub(1);
            if *n == 0 {
                m.remove(&self.0);
            }
        }
    }
}

/// The host, port and request path of `<base_url>/<reference>`; `None` when the base URL fails the host rules now.
fn target_of<'a>(s: &'a PackageSource, reference: &str) -> Option<(&'a str, u16, String)> {
    let host = base_url_host(&s.base_url)?;
    // R2: the host rules again at use time: the host is still one of the source's own
    if !s.allowed_hosts.iter().any(|h| h == host) {
        return None;
    }
    let rest = s.base_url.strip_prefix("https://")?;
    let (authority, path) = rest.split_once('/').map_or((rest, ""), |(a, p)| (a, p));
    let port = match authority.rsplit_once(':') {
        Some((_, p)) => p.parse::<u16>().ok()?,
        None => 443,
    };
    let base = path.trim_end_matches('/');
    let path = if base.is_empty() {
        format!("/{reference}")
    } else {
        format!("/{base}/{reference}")
    };
    Some((host, port, path))
}

/// Reads at most `max` bytes of `f`; `None` when it holds more.
fn read_bounded(f: std::fs::File, max: u64) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    f.take(max.saturating_add(1)).read_to_end(&mut buf).ok()?;
    (u64::try_from(buf.len()).ok()? <= max).then_some(buf)
}

/// The CA file's certificates, through the walk; `None` when the walk refuses or no certificate parses.
fn trust_roots(state_dir: &Path, name: &str) -> Option<Vec<CertificateDer<'static>>> {
    let pem = read_bounded(open_trust(state_dir, name)?, MAX_TRUST_BYTES)?;
    let roots: Vec<_> = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<_, _>>()
        .ok()?;
    (!roots.is_empty()).then_some(roots)
}

/// R4: the credential's first line, trimmed, read through the walked fd; `None` when the walk refuses, the file is
/// larger than 4 KiB or the line is empty.
fn bearer(state_dir: &Path, name: &str) -> Option<String> {
    let bytes = read_bounded(open_credential(state_dir, name)?, MAX_CREDENTIAL_BYTES)?;
    let text = std::str::from_utf8(&bytes).ok()?;
    let line = text.lines().next()?.trim();
    // a header value is printable ASCII without CR or LF, so the line can never add a header
    (!line.is_empty() && line.bytes().all(|c| c.is_ascii_graphic() || c == b' '))
        .then(|| line.to_owned())
}

/// What the request check produced: everything the fetch needs, with no dial made yet.
struct Planned {
    source: PackageSource,
    expected: ArtifactDigest,
    expected_size: Option<u64>,
    host: String,
    port: u16,
    path: String,
    roots: Vec<CertificateDer<'static>>,
    bearer: Option<String>,
}

/// The cheap checks that run before the 202 (slice 3a R1): the body's forms, the source lookup and the source and trust
/// policy. Returns the source and the expected digest.
fn admissible(
    req: &ImportRequest,
    console: &Console,
) -> Result<(PackageSource, ArtifactDigest), ErrorCode> {
    if !reference_ok(&req.reference) {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    let expected = req
        .expected_artifact_digest
        .parse::<ArtifactDigest>()
        .map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
    if req.expected_size == Some(0) {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    // an ID that is not a package source's is as unknown as a deleted one
    PackageSourceId::parse_text(&req.source_id).map_err(|_| err::ERR_CONCEALED_NOT_FOUND)?;
    let source = console
        .store
        .read(|e: &Enrollment| e.package_source(&req.source_id).cloned())
        .map_err(|_| auz::AUZ_DEPENDENCY_UNAVAILABLE)?
        .ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
    if source.kind == SourceKind::OciRegistry {
        return Err(err::ERR_FEATURE_DISABLED);
    }
    // SEAM-01 INV-WS-53: a "system" source would need the OS trust store, which nv-stx never uses
    if ca_file(&source.tls_trust).is_none() {
        return Err(err::ERR_FEATURE_DISABLED);
    }
    Ok((source, expected))
}

/// The checks before the dial step, in order (R1-R4); a refusal here writes and dials nothing. The task repeats
/// [`admissible`] first, since the source may have changed since the 202.
fn plan(req: ImportRequest, console: &Console) -> Result<Planned, ErrorCode> {
    let (source, expected) = admissible(&req, console)?;
    let ca = ca_file(&source.tls_trust).ok_or(err::ERR_FEATURE_DISABLED)?;
    let (host, port, path) =
        target_of(&source, &req.reference).ok_or(con::CON_IMPORT_SOURCE_POLICY)?;
    if req
        .expected_size
        .is_some_and(|n| n > source.max_artifact_bytes)
    {
        return Err(con::CON_IMPORT_SOURCE_POLICY);
    }
    let roots = trust_roots(&console.state_dir, ca).ok_or(con::CON_IMPORT_SOURCE_POLICY)?;
    // SEAM-17 INV-MGT-13: the credential is read at use time through the walked fd only, and a refused walk is no dial
    let bearer = match &source.credential_ref {
        Some(c) => Some(bearer(&console.state_dir, &c.file).ok_or(con::CON_IMPORT_SOURCE_POLICY)?),
        None => None,
    };
    let (host, path) = (host.to_owned(), path);
    Ok(Planned {
        source,
        expected,
        expected_size: req.expected_size,
        host,
        port,
        path,
        roots,
        bearer,
    })
}

/// A `.part` file removed on drop unless it was renamed into place.
struct Part {
    path: PathBuf,
    kept: bool,
}

impl Drop for Part {
    fn drop(&mut self) {
        if !self.kept {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// `<state>/sources/staging`, created 0700 when absent; `None` when it is not a 0700 directory of this process.
fn staging_dir(state_dir: &Path) -> Option<PathBuf> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    let dir = state_dir.join(SOURCES_DIR).join(STAGING_DIR);
    let _ = std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir);
    let m = std::fs::symlink_metadata(&dir).ok()?;
    (m.is_dir()
        && m.permissions().mode() & 0o777 == 0o700
        && m.uid() == rustix::process::geteuid().as_raw())
    .then_some(dir)
}

/// R8: removes leftover `*.part` files in staging (console start).
pub(crate) fn clean_staging(state_dir: &Path) {
    let dir = state_dir.join(SOURCES_DIR).join(STAGING_DIR);
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return;
    };
    for e in entries.flatten() {
        if e.file_name().to_str().is_some_and(|n| n.ends_with(".part")) {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The fetch from the dial on: connect, exchange, stage, check (operation `op`). The error is the refusal's code.
async fn fetch(p: &Planned, console: &Console, op: &str) -> Result<Imported, ErrorCode> {
    let grant = EgressGrant::new(
        None,
        EgressOwner::Console,
        EgressPurpose::E18,
        NetworkPlane::External,
        Destination::Host {
            name: p.host.clone(),
            port: p.port,
        },
        ServerIdentity {
            dns_name: p.host.clone(),
            trust_anchor: p.source.tls_trust.clone(),
        },
        ConfigGeneration::new(p.source.revision).unwrap_or(ConfigGeneration::FIRST),
    );
    let server_name = grant
        .server_identity
        .server_name()
        .map_err(|_| con::CON_IMPORT_SOURCE_POLICY)?;
    let tls = client_config(ClientTlsPolicy::External, &p.roots)
        .map_err(|_| con::CON_IMPORT_SOURCE_POLICY)?;
    let target = Target::Host {
        name: p.host.clone(),
        port: p.port,
    };
    let (policy, resolver) = (
        Arc::clone(&console.egress_policy),
        Arc::clone(&console.resolver),
    );
    let g = grant.clone();
    let now = now_ms();
    // SEAM-12 INV-NET-28: the only dial is egress::connect under the grant, every resolved address judged first
    let dialled = tokio::task::spawn_blocking(move || {
        connect(&g, &target, policy.as_ref(), resolver.as_ref(), now)
    })
    .await
    .map_err(|_| con::CON_IMPORT_UNAVAILABLE)?;
    let (std_stream, _permit) = dialled.map_err(|e| match e {
        NetError::EgressUnreachable => con::CON_IMPORT_UNAVAILABLE,
        _ => con::CON_IMPORT_SOURCE_POLICY,
    })?;
    std_stream
        .set_nonblocking(true)
        .map_err(|_| con::CON_IMPORT_UNAVAILABLE)?;
    let tcp =
        tokio::net::TcpStream::from_std(std_stream).map_err(|_| con::CON_IMPORT_UNAVAILABLE)?;

    let dir = staging_dir(&console.state_dir).ok_or(err::ERR_INTERNAL)?;
    let mut name = [0u8; 16];
    SystemRandom::new()
        .fill(&mut name)
        .map_err(|_| err::ERR_INTERNAL)?;
    let mut part = Part {
        path: dir.join(format!("{}.part", hex(&name))),
        kept: false,
    };
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
            .open(&part.path)
            .map_err(|_| err::ERR_INTERNAL)?
    };
    let req = http::Request {
        host: &p.host,
        port: p.port,
        path: &p.path,
        bearer: p.bearer.as_deref(),
        max_bytes: p.source.max_artifact_bytes,
        expected_size: p.expected_size,
        bytes_per_s: p.source.bandwidth_limit_bytes_per_s,
    };
    let got = http::get(tcp, Arc::new(tls), server_name, &req, &mut file).await;
    // the stream's SHA-256 is computed again by the precheck, which reads the staged file
    let (size, _) = match got {
        Ok(v) => v,
        Err(http::Failure::Redirect) => {
            // SEAM-12 INV-NET-28: redirects are Deny; a 3xx is refused, never followed
            return Err(match grant.redirect() {
                Err(_) => con::CON_IMPORT_SOURCE_POLICY,
                Ok(()) => con::CON_IMPORT_UNAVAILABLE,
            });
        }
        Err(http::Failure::Policy) => return Err(con::CON_IMPORT_SOURCE_POLICY),
        Err(http::Failure::Unavailable) => return Err(con::CON_IMPORT_UNAVAILABLE),
        Err(http::Failure::Local) => return Err(err::ERR_INTERNAL),
    };
    set_live(op, ImportState::Verifying);
    file.sync_all().map_err(|_| err::ERR_INTERNAL)?;
    file.seek(SeekFrom::Start(0))
        .map_err(|_| err::ERR_INTERNAL)?;
    let digest = manifest_digest(&mut file, size)?;
    if digest != p.expected {
        return Err(dep::DEP_ARTIFACT_DIGEST_MISMATCH);
    }
    // The staged file keeps this import's own random name: two imports of one digest never share a path, so the
    // bytes the precheck reads are the bytes the cache step renames (a leftover is a `*.part`, swept at start).
    let staged = part.path.clone();
    part.kept = true;
    std::fs::File::open(&dir)
        .and_then(|d| d.sync_all())
        .map_err(|_| err::ERR_INTERNAL)?;
    Ok(Imported {
        digest,
        size,
        staged,
    })
}

const BLOCK: usize = 512;

/// One ustar header of the container's first two entries: its name, size and type, checksum verified.
fn header(b: &[u8; BLOCK]) -> Option<(&[u8], u64, u8)> {
    let field = |from: usize, to: usize| b.get(from..to).unwrap_or(&[]);
    let octal = |f: &[u8]| -> Option<u64> {
        let digits: &[u8] = f
            .split(|c| *c == 0 || *c == b' ')
            .find(|s| !s.is_empty())
            .unwrap_or(&[]);
        if digits.is_empty() || !digits.iter().all(|c| (b'0'..=b'7').contains(c)) {
            return None;
        }
        u64::from_str_radix(std::str::from_utf8(digits).ok()?, 8).ok()
    };
    let sum: u64 = b
        .iter()
        .enumerate()
        .map(|(i, c)| {
            if (148..156).contains(&i) {
                32
            } else {
                u64::from(*c)
            }
        })
        .sum();
    if octal(field(148, 156))? != sum || field(257, 263) != b"ustar\0" {
        return None;
    }
    // the first two entries are short names written without a prefix (artifact-container.v1 §2)
    if field(345, 500).iter().any(|c| *c != 0) {
        return None;
    }
    let name = field(0, 100);
    let name = name.split(|c| *c == 0).next().unwrap_or(&[]);
    Some((name, octal(field(124, 136))?, *b.get(156)?))
}

/// R8: the artifact digest of the staged container: entry 1 must be `nvx-layout` = `nvx 1\n`, entry 2 `manifest.json`
/// (at most `nv_stx_package::verify::MAX_MANIFEST_BYTES` and within the staged size), and the digest is
/// `nv_stx_package::artifact_digest` over that entry's bytes. Full verification is each card's (SEAM-23 INV-CON-20).
pub(super) fn manifest_digest(
    f: &mut std::fs::File,
    size: u64,
) -> Result<ArtifactDigest, ErrorCode> {
    Ok(nv_stx_package::artifact_digest(&manifest_bytes(f, size)?))
}

/// The `manifest.json` bytes of the container in `f` (`size` bytes): [`manifest_digest`]'s layout rules, else
/// `DEP_ARTIFACT_LAYOUT_INVALID`.
fn manifest_bytes(f: &mut std::fs::File, size: u64) -> Result<Vec<u8>, ErrorCode> {
    let layout = dep::DEP_ARTIFACT_LAYOUT_INVALID;
    let mut r = f.take(size);
    let mut block = [0u8; BLOCK];
    r.read_exact(&mut block).map_err(|_| layout)?;
    match header(&block) {
        Some((b"nvx-layout", 6, b'0')) => {}
        _ => return Err(layout),
    }
    r.read_exact(&mut block).map_err(|_| layout)?;
    if block.get(..6) != Some(b"nvx 1\n".as_slice()) || block.iter().skip(6).any(|c| *c != 0) {
        return Err(layout);
    }
    r.read_exact(&mut block).map_err(|_| layout)?;
    let len = match header(&block) {
        Some((b"manifest.json", n, b'0'))
            if n <= nv_stx_package::verify::MAX_MANIFEST_BYTES && n <= size =>
        {
            usize::try_from(n).map_err(|_| layout)?
        }
        _ => return Err(layout),
    };
    let mut manifest = vec![0u8; len];
    r.read_exact(&mut manifest).map_err(|_| layout)?;
    Ok(manifest)
}

/// WP-D1-02 task 8: the `dependencies[]` the manifest of the cached artifact `artifact` declares (SEAM-19 §3.14), read
/// from the cached container's `manifest.json` ([`manifest_bytes`]). The bytes must still hash to `artifact` (they are
/// the digest's preimage) and parse as an `ArtifactManifest` passing its schema checks (`nv_stx_package`, as the
/// upload's precheck parsed them); anything else is `CON_ARTIFACT_UNVERIFIED`: a damaged cache entry never yields a
/// guessed dependency list. Blocking: reads the container's first entries.
///
/// # Errors
/// `CON_ARTIFACT_UNVERIFIED`.
pub(crate) fn cached_dependencies(
    c: &Console,
    artifact: &str,
) -> Result<Vec<nv_stx_package::manifest::Dependency>, ErrorCode> {
    let unverified = con::CON_ARTIFACT_UNVERIFIED;
    let path = c.packages.cache_file(artifact).ok_or(unverified)?;
    let mut f = std::fs::File::open(&path).map_err(|_| unverified)?;
    let size = f.metadata().map_err(|_| unverified)?.len();
    let bytes = manifest_bytes(&mut f, size).map_err(|_| unverified)?;
    if nv_stx_package::artifact_digest(&bytes).to_string() != artifact {
        tracing::warn!(
            f.artifact = %artifact,
            "console: the cached container's manifest does not hash to its digest; no dependencies read"
        );
        return Err(unverified);
    }
    let value = nv_stx_package::json::parse_strict(&bytes, false).map_err(|_| unverified)?;
    let m: nv_stx_package::manifest::ArtifactManifest =
        serde_json::from_value(value).map_err(|_| unverified)?;
    m.validate_schema().map_err(|_| unverified)?;
    Ok(m.dependencies)
}

/// The interim audit record of an import that reached the dial step (R9): the actor and `staged:<digest>` or
/// `failed:<code>`, never the credential, the path or the CA contents.
fn audit(actor: &str, outcome: String, at_unix_ms: u64) -> Rec {
    Rec::InterimAudit(AuditRecord {
        kind: AUDIT_PACKAGE_IMPORTED.to_owned(),
        at_unix_ms,
        principal: Some(actor.to_owned()),
        grant: None,
        device_authorization: None,
        node_id: None,
        outcome,
        target_principal: None,
        action: Some(AUDIT_PACKAGE_IMPORTED_ACTION),
    })
}

/// Lowercase hex SHA-256 of `b`.
fn sha256_hex(b: &[u8]) -> String {
    hex(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b).as_ref())
}

/// The SHA-256 of the request's `Idempotency-Key` header: `Ok(None)` without one; `Err` for a repeated header or a key
/// that is not 16-128 visible ASCII bytes (SEAM-20 INV-ERR-24's length).
fn key_digest(keys: &[&str]) -> Result<Option<String>, ErrorCode> {
    match keys {
        [] => Ok(None),
        [k] if (MIN_IDEMPOTENCY_KEY_BYTES..=MAX_IDEMPOTENCY_KEY_BYTES).contains(&k.len())
            && k.bytes().all(|c| c.is_ascii_graphic()) =>
        {
            // the key is stored only as its digest, never raw
            Ok(Some(sha256_hex(k.as_bytes())))
        }
        _ => Err(err::ERR_IDEMPOTENCY_KEY_INVALID),
    }
}

/// The import from its task's start: the full slice-2 plan, the source's slot, the fetch. The flag says whether the
/// import reached the dial step (and so is audited).
async fn attempt(
    op: &str,
    req: ImportRequest,
    console: &Console,
) -> (Result<Imported, ErrorCode>, bool) {
    let planned = match plan(req, console) {
        Ok(p) => p,
        Err(code) => return (Err(code), false),
    };
    // R7: the slot is taken when the task starts; one more download than the source's budget fails the operation
    let Some(slot) = Slot::take(&planned.source.id, planned.source.max_concurrent_downloads) else {
        return (Err(con::CON_IMPORT_SOURCE_POLICY), false);
    };
    let result = fetch(&planned, console, op).await;
    drop(slot);
    (result, true)
}

/// `rec` ended `cached` as the cache entry `e` at `now` (D329h-R5).
fn cached_record(rec: &ImportOperation, e: &CacheEntry, now: u64) -> ImportOperation {
    ImportOperation {
        state: ImportState::Cached,
        updated_at_unix_ms: now,
        result: Some(ImportResult {
            artifact_digest: e.artifact.clone(),
            size: e.size,
            stream_sha256: e.stream_sha256.clone(),
            kind: e.kind.clone(),
            package_id: e.package_id.clone(),
            release_id: e.release_id.clone(),
            version: e.version.clone(),
            signature_status: e.precheck.signature_status.clone(),
            provenance_status: e.precheck.provenance_status.clone(),
        }),
        failure: None,
        ..rec.clone()
    }
}

/// Slice 3b's step after staging (D329h-R1..R4): the console precheck of the staged file, then the cache commit with
/// the terminal `cached` record and its audit in the entry's batch. The staged file is gone afterwards in every case.
/// `pdk` is the console's role (`Development` mode when set, as for uploads).
fn cache_import(c: &Console, rec: &ImportOperation, i: &Imported, pdk: bool) -> Settled {
    let x = Expected {
        digest: i.digest,
        total_size: i.size,
        release: None,
    };
    // SEAM-23 INV-CON-20: the console precheck selects artifacts only; every card verifies again under its own policy
    let clock = c.wall_ms();
    let entry = match packages::precheck_trust(c, pdk)
        .and_then(|t| packages::verify(clock, &i.staged, &x, pdk, t.as_ref(), "import", &rec.owner))
    {
        Ok(e) => e,
        Err(f) => {
            let _ = std::fs::remove_file(&i.staged);
            return Settled::Refused(f.code);
        }
    };
    let now = now_ms();
    // SEAM-17 INV-MGT-07: the entry, the terminal state and its audit record are one durable batch
    let also = |e: &CacheEntry| {
        vec![
            Rec::ImportOp(cached_record(rec, e, now)),
            audit(&rec.owner, format!("cached:{}", e.artifact), now),
        ]
    };
    match packages::cache_with(c, &i.staged, entry, true, &also) {
        Ok(e) => Settled::Cached(Box::new(cached_record(rec, &e, now))),
        Err(NotCached::Refused(code)) => Settled::Refused(code.to_owned()),
        Err(NotCached::Unavailable) => Settled::Unrecorded,
    }
}

/// The detached task of operation `rec`: runs the import, then caches it or writes the `failed` state, each with its
/// audit record.
async fn run(rec: ImportOperation, req: ImportRequest, console: Arc<Console>) {
    set_live(&rec.op, ImportState::Downloading);
    let (result, dialled) = attempt(&rec.op, req, &console).await;
    let settled = match result {
        Ok(i) => {
            // R1: the staged file is verifying until it is cached or refused
            set_live(&rec.op, ImportState::Verifying);
            let (c2, r2) = (Arc::clone(&console), rec.clone());
            let pdk = console.store.identity().role == ROLE_PDK;
            // a task that did not finish may have committed: never written over, the sweep settles it
            tokio::task::spawn_blocking(move || cache_import(&c2, &r2, &i, pdk))
                .await
                .unwrap_or(Settled::Unrecorded)
        }
        Err(code) => Settled::Refused(code.name().unwrap_or("ERR_INTERNAL").to_owned()),
    };
    match settled {
        Settled::Cached(done) => {
            clear_live(&rec.op);
            tracing::info!(
                f.operation_id = %rec.op,
                f.package_source_id = %rec.source_id,
                f.artifact_digest = %done.result.as_ref().map_or("", |r| r.artifact_digest.as_str()),
                f.size = done.result.as_ref().map_or(0, |r| r.size),
                "console: package cached"
            );
        }
        Settled::Refused(code) => {
            let now = now_ms();
            let done = rec.failed_with(&code, now);
            let audit = dialled.then(|| audit(&rec.owner, format!("failed:{code}"), now));
            let c2 = Arc::clone(&console);
            // SEAM-17 INV-MGT-07: the terminal state and its audit record are one durable batch
            let written =
                tokio::task::spawn_blocking(move || import_op::finish(&c2.store, &done, audit))
                    .await;
            clear_live(&rec.op);
            if matches!(written, Ok(Ok(()))) {
                tracing::warn!(
                    f.operation_id = %rec.op,
                    f.package_source_id = %rec.source_id,
                    f.code = %code,
                    "console: package import refused"
                );
            } else {
                tracing::error!(
                    f.operation_id = %rec.op,
                    f.code = %code,
                    "console: package import's terminal state not recorded"
                );
            }
        }
        Settled::Unrecorded => {
            clear_live(&rec.op);
            tracing::error!(
                f.operation_id = %rec.op,
                f.code = "ERR_DEPENDENCY_UNAVAILABLE",
                "console: package import's terminal state not recorded"
            );
        }
    }
}

/// `POST /v1/system/plugin-packages`; `keys` are the request's `Idempotency-Key` header values.
pub(crate) async fn import(
    body: &[u8],
    keys: &[&str],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if let Err(code) = admit(session, console) {
        return Answer::Problem(code, None);
    }
    let key_sha256 = match key_digest(keys) {
        Ok(k) => k,
        Err(code) => return Answer::Problem(code, None),
    };
    let Some(req) = parse::<ImportRequest>(body) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    if let Err(code) = admissible(&req, console) {
        return Answer::Problem(code, None);
    }
    let Ok(canonical) = serde_json::to_vec(&req) else {
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    let Ok(op) = OperationId::generate(&mut entropy()) else {
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    let now = now_ms();
    let rec = ImportOperation {
        op: op.to_text(),
        owner: session.principal_id.to_text(),
        source_id: req.source_id.clone(),
        reference: req.reference.clone(),
        expected_artifact_digest: req.expected_artifact_digest.clone(),
        expected_size: req.expected_size,
        key_sha256,
        body_sha256: sha256_hex(&canonical),
        state: ImportState::Pending,
        created_at_unix_ms: now,
        updated_at_unix_ms: now,
        result: None,
        failure: None,
        removed: false,
    };
    let c = Arc::clone(console);
    // The create and the task start live in one detached task, so a request dropped at its deadline while the
    // record is being written can never leave a durable pending record without its import running.
    tokio::spawn(async move {
        let c2 = Arc::clone(&c);
        let created = tokio::task::spawn_blocking(move || import_op::create(&c2.store, &rec))
            .await
            .unwrap_or(Err(err::ERR_INTERNAL));
        match created {
            Ok(Created::New(rec)) => {
                // the answer shows the pending record, rendered before the import task can move it on
                let answer = json(202, &view(&rec));
                // the import runs to its terminal state whatever happens to this request's connection
                tokio::spawn(run(rec, req, c));
                answer
            }
            // the same key and body: the same operation, nothing started
            Ok(Created::Replay(rec)) => json(202, &view(&rec)),
            Err(code) => Answer::Problem(code, None),
        }
    })
    .await
    .unwrap_or(Answer::Problem(err::ERR_INTERNAL, None))
}

#[cfg(test)]
mod tests {
    use super::reference_ok;

    #[test]
    fn a_reference_is_one_file_name() {
        for ok in ["pkg-1.0.nvx", "a", "A_b.c-d", &"a".repeat(128)] {
            assert!(reference_ok(ok), "{ok}");
        }
        for bad in [
            "",
            ".nvx",
            "-a",
            "a/b",
            "../a",
            "a..b",
            "a b",
            "a?b",
            "a%2fb",
            &"a".repeat(129),
        ] {
            assert!(!reference_ok(bad), "{bad}");
        }
    }
}
