//! `/v1/system/package-sources` (WP-D3-29 task 2 slice 1; SEAM-23 §3.16.1 `PackageSource`, §11 `S/package-sources`,
//! OD-CON-09 closed with write-only credential references; nv-stx3's owner rulings D329s-R1..R9 of 8 November 2026):
//! the sources a later slice imports through. Configuration only: nothing here fetches or dials.
//!
//! - `POST` the document → 201 with the view; `GET` → the live sources sorted by id; `GET /{po}` → one view.
//! - `PATCH /{po}` merges the given members into the stored document (a `null` clears `credential_ref` or
//!   `bandwidth_limit_bytes_per_s`; any other `null` is refused) and validates the result as a whole; `DELETE /{po}`
//!   (no body). Both take `If-Match: "r<revision>"`: missing is 428 `ERR_PRECONDITION_REQUIRED`, any other value 412
//!   `ERR_REVISION_CONFLICT`, with nothing written.
//! - Every route is `console:sources.admin` (the action gate; no row is a read) and needs an unrestricted session not
//!   under `must_change` ([`super::grants::admit`]).
//! - The document (`deny_unknown_fields`): `kind`, an `https://` `base_url` (no userinfo, query or fragment, at most
//!   512 bytes, its host one of `allowed_hosts`), 1..=16 exact lowercase DNS `allowed_hosts` (no wildcard, no IP
//!   literal, each at most 253 bytes), `max_redirects` 0..=5 (3), `max_artifact_bytes` 1..=2 GiB (2 GiB),
//!   `max_concurrent_downloads` 1..=4 (4), an optional `bandwidth_limit_bytes_per_s` ≥ 1, `tls_trust` (`"system"`,
//!   the default, or since slice 2 `{"ca_file": "<name>"}`, a CA file the operator placed in `<state>/sources/trust/`,
//!   checked with the credential walk below except that 0644 is fine: a CA is not secret), and an optional
//!   `credential_ref` `{"file": "<name>"}`. `"system"` is still accepted so existing sources keep decoding, but an
//!   import from a `"system"` source is `ERR_FEATURE_DISABLED`: no OS trust store is ever used (SEAM-01 INV-WS-53). Every refusal is `ERR_MALFORMED_MESSAGE` (400), the
//!   console's one field problem, with nothing written (the console's problem renderer carries no `field_errors` yet).
//! - R3, write-only credentials: the value never enters the API. `credential_ref` names a file the operator placed in
//!   `<state>/sources/credentials/`; at create and at a PATCH that sets it the console checks, opening each directory
//!   beneath the state directory with `O_NOFOLLOW` and the file with `O_PATH|O_NOFOLLOW`, that it is a regular file
//!   owned by the console's uid with mode 0600, and never reads it. No view, list, log or audit record carries the
//!   name: views say `credential_set` only.
//! - At most [`MAX_PACKAGE_SOURCES`] live sources (`ERR_LIMIT_EXCEEDED`); IDs come from the console CSPRNG.
//! - Each write is one store batch with its `con.source.changed` C1 audit record (R5, R6; nv-stx3's SEAM-18 owner
//!   ruling of 9 November 2026), before the answer.

use std::path::Path;
use std::sync::Arc;

use nv_stx_auth::session::VerifiedSession;
use nv_stx_errors::{ErrorCode, auz, err};
use nv_stx_telemetry::audit::proto::{ConSourceChanged, audit_details::Details};
use nv_stx_types::id::PackageSourceId;
use serde::{Deserialize, Serialize};

use super::enroll::{Items, json, now_ms, parse, store_answer};
use super::grants::admit;
use super::{Answer, Console, audit, entropy};
use crate::store::sources::{CA_FILE_PREFIX, CredentialRef, PackageSource, SourceKind, ca_file};
use crate::store::{Enrollment, Rec, TxnError};

/// The collection.
pub(crate) const PACKAGE_SOURCES_PATH: &str = "/v1/system/package-sources";
/// The audit kind of every source write: `con.source.changed` (0x000B0013), a C1 record in the source's store batch.
pub(crate) use nv_stx_telemetry::audit::kinds::CON_SOURCE_CHANGED as AUDIT_SOURCE_CHANGED;
/// Its shared audit action code.
pub(crate) const AUDIT_SOURCE_CHANGED_ACTION: u32 = 34;
/// The most live sources a console holds (R4).
pub(crate) const MAX_PACKAGE_SOURCES: usize = 32;
/// `<state>/sources`.
pub(crate) const SOURCES_DIR: &str = "sources";
/// `<state>/sources/credentials`, where the operator places credential files.
pub(crate) const CREDENTIALS_DIR: &str = "credentials";
/// `<state>/sources/trust`, where the operator places a source's CA file (slice 2, R3).
pub(crate) const TRUST_DIR: &str = "trust";

const MAX_BASE_URL: usize = 512;
const MAX_HOSTS: usize = 16;
const MAX_HOST_LEN: usize = 253;
const MAX_REDIRECTS: u64 = 5;
const DEFAULT_REDIRECTS: u8 = 3;
const MAX_ARTIFACT_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_DOWNLOADS: u64 = 4;
const TLS_SYSTEM: &str = "system";

/// The `{po}` of an item target, `None` for anything else (an empty or nested segment, a query).
pub(crate) fn item(target: &str) -> Option<&str> {
    target
        .strip_prefix(PACKAGE_SOURCES_PATH)?
        .strip_prefix('/')
        .filter(|p| !p.is_empty() && !p.contains('/') && !p.contains('?'))
}

/// The submitted document (create, and a PATCH's merged result).
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    kind: SourceKind,
    base_url: String,
    allowed_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_redirects: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_artifact_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_concurrent_downloads: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bandwidth_limit_bytes_per_s: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tls_trust: Option<TrustDoc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    credential_ref: Option<CredentialRef>,
}

/// `tls_trust` in a document or a view: `"system"` or `{"ca_file": "<name>"}` (slice 2, R3).
#[derive(Clone, Serialize, Deserialize)]
#[serde(untagged)]
enum TrustDoc {
    Named(String),
    CaFile(CaFileDoc),
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CaFileDoc {
    ca_file: String,
}

impl TrustDoc {
    /// The stored form ([`PackageSource::tls_trust`]), `None` for anything but `system` or a well-named CA file.
    fn stored(&self) -> Option<String> {
        match self {
            TrustDoc::Named(n) if n == TLS_SYSTEM => Some(TLS_SYSTEM.to_owned()),
            TrustDoc::CaFile(c) if credential_name_ok(&c.ca_file) => {
                Some(format!("{CA_FILE_PREFIX}{}", c.ca_file))
            }
            _ => None,
        }
    }

    fn of(stored: &str) -> Self {
        match ca_file(stored) {
            Some(n) => TrustDoc::CaFile(CaFileDoc {
                ca_file: n.to_owned(),
            }),
            None => TrustDoc::Named(stored.to_owned()),
        }
    }
}

/// Whether a host's last label makes it an IPv4 address to a URL parser or a resolver: the WHATWG "ends in a number"
/// rule, a label of decimal digits only (`127.0.0.1`, `127.1`, `0177.0.0.1`, `2130706433`) or `0x` followed by hex
/// digits only (`0x7f000001`, `a.0x1`, `0x`). glibc `inet_aton` reads every such form, so each is an IP literal.
fn ends_in_a_number(h: &str) -> bool {
    let last = h.rsplit('.').next().unwrap_or(h);
    last.bytes().all(|c| c.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .is_some_and(|x| x.bytes().all(|c| c.is_ascii_hexdigit()))
}

/// A lowercase DNS name: labels of 1-63 `[a-z0-9-]` not starting or ending with `-`, at most 253 bytes, and not an IPv4
/// literal in any numeric form ([`ends_in_a_number`]). `:`, `[`, `*` and uppercase are outside the alphabet, so IPv6
/// literals and wildcards are refused too.
fn dns_name_ok(h: &str) -> bool {
    (1..=MAX_HOST_LEN).contains(&h.len())
        && h.split('.').all(|l| {
            let b = l.as_bytes();
            (1..=63).contains(&b.len())
                && b.iter()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
                && b.first() != Some(&b'-')
                && b.last() != Some(&b'-')
        })
        && !ends_in_a_number(h)
}

/// The host of an acceptable `base_url`: `https://`, printable ASCII, no userinfo, query, fragment or backslash, an
/// optional port 1-65535, at most 512 bytes; `None` otherwise.
pub(crate) fn base_url_host(url: &str) -> Option<&str> {
    if url.len() > MAX_BASE_URL
        || !url.bytes().all(|c| c.is_ascii_graphic())
        || url.contains(['?', '#', '\\'])
    {
        return None;
    }
    let rest = url.strip_prefix("https://")?;
    let authority = rest.split_once('/').map_or(rest, |(a, _)| a);
    // credentials in a URL are refused: the secret never enters the API (R2, R3)
    if authority.contains('@') {
        return None;
    }
    let host = match authority.rsplit_once(':') {
        Some((h, port)) => (port.len() <= 5
            && port.bytes().all(|c| c.is_ascii_digit())
            && port.parse::<u16>().is_ok_and(|p| p >= 1))
        .then_some(h)?,
        None => authority,
    };
    dns_name_ok(host).then_some(host)
}

/// A credential file name: 1-63 bytes of `[a-z0-9._-]`, starting with a letter or digit (so never `/`, `..` or a
/// leading `.`).
pub(crate) fn credential_name_ok(n: &str) -> bool {
    let b = n.as_bytes();
    (1..=63).contains(&b.len())
        && b.first()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
        })
}

/// Slice 1b (#1423 review LOW-1): a directory on the credential walk is the console's own and writable by no one
/// else, so no other local account can rename one credential file onto another source's name.
#[cfg(target_os = "linux")]
fn walked_dir_ok(st_uid: u32, st_mode: u32, uid: u32) -> bool {
    st_uid == uid && st_mode & 0o022 == 0
}

/// The walk of R3 (slice 1) and R3/R4 (slice 2), one function for the check and the use: `<state_dir>/sources/<sub>/
/// <name>` is opened and returned when it is a regular file with one link, owned by this process's effective uid, with
/// permission bits passing `mode_ok`, beneath state, sources and `<sub>` directories that each pass `walked_dir_ok`.
/// `sources` and `<sub>` are each opened beneath their parent's fd with `O_DIRECTORY|O_NOFOLLOW`, so a symlink anywhere
/// below the state directory refuses. The file is opened with `O_NOFOLLOW` (a symlink is seen as one) and, when `read`
/// is false, `O_PATH`, so its contents are never readable through the fd; when `read` is true, `O_RDONLY|O_NONBLOCK`
/// (a FIFO never blocks the open, and is refused by the `fstat` that follows). The caller reads through the returned fd
/// and never opens the path a second time.
#[cfg(target_os = "linux")]
fn walk_open(
    state_dir: &Path,
    sub: &str,
    name: &str,
    read: bool,
    mode_ok: fn(u32) -> bool,
) -> Option<rustix::fd::OwnedFd> {
    use rustix::fs::{FileType, Mode, OFlags, fstat, open, openat};
    if !credential_name_ok(name) {
        return None;
    }
    let uid = rustix::process::geteuid().as_raw();
    let owned_dir = |fd: &rustix::fd::OwnedFd| {
        fstat(fd).is_ok_and(|st| walked_dir_ok(st.st_uid, st.st_mode, uid))
    };
    let dir = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let state = open(
        state_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let sources = openat(&state, SOURCES_DIR, dir, Mode::empty()).ok()?;
    let subdir = openat(&sources, sub, dir, Mode::empty()).ok()?;
    if ![&state, &sources, &subdir].into_iter().all(owned_dir) {
        return None;
    }
    // SEAM-17 INV-MGT-13: O_PATH for a check: the console checks the file and never reads the secret it holds
    let flags = if read {
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC
    } else {
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC
    };
    let file = openat(&subdir, name, flags, Mode::empty()).ok()?;
    let st = fstat(&file).ok()?;
    // one link only: a hard link to another console-owned file (a key) is never a reference
    (FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
        && st.st_uid == uid
        && mode_ok(st.st_mode & 0o7777)
        && st.st_nlink == 1)
        .then_some(file)
}

/// Off Linux there is no `O_PATH`: every reference is refused (fail closed).
#[cfg(not(target_os = "linux"))]
fn walk_open(
    _state_dir: &Path,
    _sub: &str,
    _name: &str,
    _read: bool,
    _mode_ok: fn(u32) -> bool,
) -> Option<std::fs::File> {
    None
}

/// A credential file is exactly 0600.
fn credential_mode(m: u32) -> bool {
    m == 0o600
}

/// A CA file is writable by no one but its owner (0644 or 0600; it is not secret) and has no special bits.
fn trust_mode(m: u32) -> bool {
    m & 0o7022 == 0
}

/// R3 at create and PATCH: whether `<state_dir>/sources/credentials/<name>` passes the walk, never reading it.
fn credential_file_ok(state_dir: &Path, name: &str) -> bool {
    walk_open(state_dir, CREDENTIALS_DIR, name, false, credential_mode).is_some()
}

/// R3 (slice 2) at create and PATCH: whether `<state_dir>/sources/trust/<name>` passes the walk.
fn trust_file_ok(state_dir: &Path, name: &str) -> bool {
    walk_open(state_dir, TRUST_DIR, name, false, trust_mode).is_some()
}

/// R4 at fetch time: the credential file through the same walk, opened for reading; `None` when the walk refuses.
pub(crate) fn open_credential(state_dir: &Path, name: &str) -> Option<std::fs::File> {
    walk_open(state_dir, CREDENTIALS_DIR, name, true, credential_mode).map(std::fs::File::from)
}

/// R3 at fetch time: the CA file through the same walk, opened for reading.
pub(crate) fn open_trust(state_dir: &Path, name: &str) -> Option<std::fs::File> {
    walk_open(state_dir, TRUST_DIR, name, true, trust_mode).map(std::fs::File::from)
}

/// The stored source for a valid document, or `None` (any rule of R2 broken).
fn build(d: Document, id: String, revision: u64, created_unix_ms: u64) -> Option<PackageSource> {
    let mut hosts = d.allowed_hosts.clone();
    hosts.sort();
    hosts.dedup();
    let hosts_ok = (1..=MAX_HOSTS).contains(&d.allowed_hosts.len())
        && hosts.len() == d.allowed_hosts.len()
        && d.allowed_hosts.iter().all(|h| dns_name_ok(h));
    let host = base_url_host(&d.base_url)?;
    if !hosts_ok || !d.allowed_hosts.iter().any(|h| h == host) {
        return None;
    }
    let max_redirects = match d.max_redirects {
        None => DEFAULT_REDIRECTS,
        Some(n) if n <= MAX_REDIRECTS => u8::try_from(n).ok()?,
        Some(_) => return None,
    };
    let max_artifact_bytes = d.max_artifact_bytes.unwrap_or(MAX_ARTIFACT_BYTES);
    let downloads = d.max_concurrent_downloads.unwrap_or(MAX_DOWNLOADS);
    if !(1..=MAX_ARTIFACT_BYTES).contains(&max_artifact_bytes)
        || !(1..=MAX_DOWNLOADS).contains(&downloads)
        || d.bandwidth_limit_bytes_per_s == Some(0)
    {
        return None;
    }
    let tls_trust = match d.tls_trust {
        None => TLS_SYSTEM.to_owned(),
        Some(t) => t.stored()?,
    };
    if d.credential_ref
        .as_ref()
        .is_some_and(|c| !credential_name_ok(&c.file))
    {
        return None;
    }
    Some(PackageSource {
        id,
        kind: d.kind,
        base_url: d.base_url,
        allowed_hosts: d.allowed_hosts,
        max_redirects,
        max_artifact_bytes,
        max_concurrent_downloads: u8::try_from(downloads).ok()?,
        bandwidth_limit_bytes_per_s: d.bandwidth_limit_bytes_per_s,
        tls_trust,
        credential_ref: d.credential_ref,
        revision,
        created_unix_ms,
        deleted: false,
    })
}

/// The stored source as a document again (the base a PATCH merges into).
fn document_of(s: &PackageSource) -> Document {
    Document {
        kind: s.kind,
        base_url: s.base_url.clone(),
        allowed_hosts: s.allowed_hosts.clone(),
        max_redirects: Some(u64::from(s.max_redirects)),
        max_artifact_bytes: Some(s.max_artifact_bytes),
        max_concurrent_downloads: Some(u64::from(s.max_concurrent_downloads)),
        bandwidth_limit_bytes_per_s: s.bandwidth_limit_bytes_per_s,
        tls_trust: Some(TrustDoc::of(&s.tls_trust)),
        credential_ref: s.credential_ref.clone(),
    }
}

/// R7's view. `credential_ref` has no member here: only whether one is set.
#[derive(Serialize)]
struct SourceView {
    id: String,
    kind: SourceKind,
    base_url: String,
    allowed_hosts: Vec<String>,
    max_redirects: u8,
    max_artifact_bytes: u64,
    max_concurrent_downloads: u8,
    bandwidth_limit_bytes_per_s: Option<u64>,
    /// `"system"` (which an import refuses: no OS trust store) or `{"ca_file": "<name>"}`.
    tls_trust: TrustDoc,
    credential_set: bool,
    revision: u64,
    /// `"r<revision>"`, the value `If-Match` takes.
    etag: String,
    /// Only in a delete's answer.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    deleted: bool,
}

fn etag(revision: u64) -> String {
    format!("\"r{revision}\"")
}

fn view(s: &PackageSource) -> SourceView {
    SourceView {
        id: s.id.clone(),
        kind: s.kind,
        base_url: s.base_url.clone(),
        allowed_hosts: s.allowed_hosts.clone(),
        max_redirects: s.max_redirects,
        max_artifact_bytes: s.max_artifact_bytes,
        max_concurrent_downloads: s.max_concurrent_downloads,
        bandwidth_limit_bytes_per_s: s.bandwidth_limit_bytes_per_s,
        tls_trust: TrustDoc::of(&s.tls_trust),
        // SEAM-17 INV-MGT-13: write-only; the view says whether a reference is set, never which
        credential_set: s.credential_ref.is_some(),
        revision: s.revision,
        etag: etag(s.revision),
        deleted: s.deleted,
    }
}

/// A write's change: the closed code `ConSourceChanged.change` carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub(crate) enum Change {
    Created = 1,
    Updated = 2,
    Deleted = 3,
}

/// The C1 record of a write: the administrator `who` as the actor, source `po` as the target (system scope,
/// `package_source`), action 34 and details `ConSourceChanged` with the source ID and `change`. Identifiers and a code
/// only: never the base URL, the allowed hosts, the credential reference or any secret (R6; SEAM-17 INV-MGT-13).
/// `ERR_INTERNAL` when the ID, the draw or the encode fails: the caller writes nothing.
fn audit(
    e: &Enrollment,
    console_id: [u8; 16],
    now: u64,
    who: audit::Who,
    po: &str,
    change: Change,
) -> Result<Rec, ErrorCode> {
    let po = *PackageSourceId::parse_text(po)
        .map_err(|_| err::ERR_INTERNAL)?
        .as_bytes();
    audit::record(
        e,
        console_id,
        now,
        &audit::Draft {
            kind: AUDIT_SOURCE_CHANGED,
            action: AUDIT_SOURCE_CHANGED_ACTION,
            who,
            what: audit::What::PackageSource(po),
            refused: None,
            details: Some(Details::ConSourceChanged(ConSourceChanged {
                source_id: po.to_vec(),
                change: change as u32,
            })),
        },
    )
}

/// The audit actor of `session`: the administrator in that session.
fn who(session: &VerifiedSession) -> audit::Who {
    audit::Who::Admin {
        principal: *session.principal_id.as_bytes(),
        session: Some(*session.session_id.as_bytes()),
    }
}

type Done = Result<Result<PackageSource, TxnError<ErrorCode>>, tokio::task::JoinError>;

/// The answer of a write: `status` with the source's view as stored now, or the refusal.
fn finish(status: u16, done: Done, what: &'static str) -> Answer {
    match done {
        Ok(Ok(s)) => {
            // the reference's name stays out of the log too (R3)
            tracing::info!(
                f.package_source_id = %s.id,
                f.revision = s.revision,
                f.change = what,
                "console: package source changed"
            );
            json(status, &view(&s))
        }
        Ok(Err(e)) => store_answer(e, |code| Answer::Problem(code, None)),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `POST /v1/system/package-sources`.
pub(crate) async fn create(
    body: &[u8],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if let Err(code) = admit(session, console) {
        return Answer::Problem(code, None);
    }
    let Ok(po) = PackageSourceId::generate(&mut entropy()) else {
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    let now = now_ms();
    let Some(source) = parse::<Document>(body).and_then(|d| build(d, po.to_text(), 1, now)) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    if source
        .credential_ref
        .as_ref()
        .is_some_and(|c| !credential_file_ok(&console.state_dir, &c.file))
        || ca_file(&source.tls_trust).is_some_and(|n| !trust_file_ok(&console.state_dir, n))
    {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    }
    let (c, actor) = (Arc::clone(console), who(session));
    let done = tokio::task::spawn_blocking(move || {
        c.store.transact(|e: &Enrollment| {
            if e.live_package_sources().count() >= MAX_PACKAGE_SOURCES {
                return Err(err::ERR_LIMIT_EXCEEDED);
            }
            // SEAM-17 INV-MGT-07: the source and its audit record are one durable batch before the answer
            // SEAM-18 INV-TEL-02: no 201 before the C1 record is durable, in that same batch
            let a = audit(
                e,
                c.store.console_id_bytes(),
                now,
                actor,
                &source.id,
                Change::Created,
            )?;
            Ok((vec![Rec::Source(source.clone()), a], source))
        })
    })
    .await;
    finish(201, done, "created")
}

/// `GET /v1/system/package-sources`: the live sources, sorted by id.
pub(crate) fn list(console: &Console) -> Answer {
    match console.store.read(|e| {
        let mut items: Vec<SourceView> = e.live_package_sources().map(view).collect();
        items.sort_by(|a, b| a.id.cmp(&b.id));
        items
    }) {
        Ok(items) => json(200, &Items { items }),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// `GET /v1/system/package-sources/{po}`; a deleted or unknown source is the concealed 404.
pub(crate) fn get(po: &str, console: &Console) -> Answer {
    match console.store.read(|e| e.package_source(po).map(view)) {
        Ok(Some(v)) => json(200, &v),
        Ok(None) => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        Err(_) => Answer::Problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, None),
    }
}

/// A PATCH body: an object whose `null` members are only the two clearable ones.
fn patch_members(body: &[u8]) -> Option<serde_json::Map<String, serde_json::Value>> {
    let serde_json::Value::Object(m) = parse::<serde_json::Value>(body)? else {
        return None;
    };
    m.iter()
        .all(|(k, v)| {
            !v.is_null() || matches!(k.as_str(), "credential_ref" | "bandwidth_limit_bytes_per_s")
        })
        .then_some(m)
}

/// `PATCH /v1/system/package-sources/{po}`: the merged document is validated whole; an unchanged result answers the
/// view and writes nothing.
pub(crate) async fn update(
    po: &str,
    if_match: Option<&str>,
    body: &[u8],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if let Err(code) = admit(session, console) {
        return Answer::Problem(code, None);
    }
    // SEAM-17 INV-MGT-11: a change to an existing resource needs its current revision
    let Some(if_match) = if_match else {
        return Answer::Problem(err::ERR_PRECONDITION_REQUIRED, None);
    };
    let Some(members) = patch_members(body) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    // R3: a PATCH that sets a reference has its file checked, before any store work
    if let Some(v) = members.get("credential_ref").filter(|v| !v.is_null()) {
        let checked = serde_json::from_value::<CredentialRef>(v.clone())
            .is_ok_and(|r| credential_file_ok(&console.state_dir, &r.file));
        if !checked {
            return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
        }
    }
    // slice 2 R3: a PATCH that names a CA file has it checked the same way
    if let Some(v) = members.get("tls_trust").filter(|v| v.is_object()) {
        let checked = serde_json::from_value::<CaFileDoc>(v.clone())
            .is_ok_and(|c| trust_file_ok(&console.state_dir, &c.ca_file));
        if !checked {
            return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
        }
    }
    let (c, po, if_match) = (Arc::clone(console), po.to_owned(), if_match.to_owned());
    let (actor, now) = (who(session), now_ms());
    let done = tokio::task::spawn_blocking(move || {
        c.store.transact(|e: &Enrollment| {
            let Some(s) = e.package_source(&po) else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            if if_match != etag(s.revision) {
                return Err(err::ERR_REVISION_CONFLICT);
            }
            let Ok(serde_json::Value::Object(mut merged)) = serde_json::to_value(document_of(s))
            else {
                return Err(err::ERR_INTERNAL);
            };
            for (k, v) in members {
                if v.is_null() {
                    merged.remove(&k);
                } else {
                    merged.insert(k, v);
                }
            }
            let next = serde_json::from_value::<Document>(serde_json::Value::Object(merged))
                .ok()
                .and_then(|d| {
                    build(
                        d,
                        s.id.clone(),
                        s.revision.saturating_add(1),
                        s.created_unix_ms,
                    )
                })
                .ok_or(err::ERR_MALFORMED_MESSAGE)?;
            let unchanged = PackageSource {
                revision: s.revision,
                ..next.clone()
            } == *s;
            if unchanged {
                return Ok((Vec::new(), s.clone()));
            }
            let a = audit(
                e,
                c.store.console_id_bytes(),
                now,
                actor,
                &next.id,
                Change::Updated,
            )?;
            Ok((vec![Rec::Source(next.clone()), a], next))
        })
    })
    .await;
    finish(200, done, "updated")
}

/// `DELETE /v1/system/package-sources/{po}` (no body): a tombstone at the next revision, answered with the deleted
/// view.
pub(crate) async fn delete(
    po: &str,
    if_match: Option<&str>,
    body: &[u8],
    session: &VerifiedSession,
    console: &Arc<Console>,
) -> Answer {
    if let Err(code) = admit(session, console) {
        return Answer::Problem(code, None);
    }
    let Some(if_match) = if_match else {
        return Answer::Problem(err::ERR_PRECONDITION_REQUIRED, None);
    };
    if !body.is_empty() {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    }
    let (c, po, if_match) = (Arc::clone(console), po.to_owned(), if_match.to_owned());
    let (actor, now) = (who(session), now_ms());
    let done = tokio::task::spawn_blocking(move || {
        c.store.transact(|e: &Enrollment| {
            let Some(s) = e.package_source(&po) else {
                return Err(err::ERR_CONCEALED_NOT_FOUND);
            };
            if if_match != etag(s.revision) {
                return Err(err::ERR_REVISION_CONFLICT);
            }
            let next = PackageSource {
                revision: s.revision.saturating_add(1),
                deleted: true,
                ..s.clone()
            };
            let a = audit(
                e,
                c.store.console_id_bytes(),
                now,
                actor,
                &next.id,
                Change::Deleted,
            )?;
            Ok((vec![Rec::Source(next.clone()), a], next))
        })
    })
    .await;
    finish(200, done, "deleted")
}

#[cfg(test)]
mod tests {
    use super::{base_url_host, credential_name_ok, dns_name_ok};

    /// The ownership half of the walk rule, which a test cannot stage without root (a directory owned by another
    /// uid): DENY another owner, at any mode, and group or other write; ALLOW the console's own 0700 and 0750.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_walked_directory_must_be_the_consoles_and_writable_by_no_one_else() {
        use super::walked_dir_ok;
        const DIR: u32 = 0o040_000;
        let uid = 1000;
        for (owner, mode) in [
            (uid + 1, 0o700),
            (uid + 1, 0o755),
            (0, 0o700),
            (uid, 0o720),
            (uid, 0o702),
            (uid, 0o777),
        ] {
            assert!(!walked_dir_ok(owner, DIR | mode, uid), "{owner} {mode:o}");
        }
        for mode in [0o700, 0o750, 0o755, 0o500] {
            assert!(walked_dir_ok(uid, DIR | mode, uid), "{mode:o}");
        }
    }

    #[test]
    fn base_urls_and_hosts_follow_r2() {
        // ALLOW
        assert_eq!(
            base_url_host("https://reg.example.com"),
            Some("reg.example.com")
        );
        assert_eq!(
            base_url_host("https://reg.example.com:8443/v2/nv-stx"),
            Some("reg.example.com")
        );
        // DENY
        for bad in [
            "http://reg.example.com/",
            "HTTPS://reg.example.com/",
            "https://u:p@reg.example.com/",
            "https://u@reg.example.com/",
            "https://reg.example.com/?x=1",
            "https://reg.example.com/#f",
            "https://reg.example.com:0/",
            "https://reg.example.com:65536/",
            "https://reg.example.com:/",
            "https://10.0.0.1/",
            "https://[::1]/",
            "https://*.example.com/",
            "https://reg.example.com/a b",
            "https://Reg.example.com/",
            "https://",
        ] {
            assert_eq!(base_url_host(bad), None, "{bad}");
        }
        let long = format!("https://reg.example.com/{}", "a".repeat(512));
        assert_eq!(base_url_host(&long), None);
        for bad in [
            "", "10.0.0.1", "a..b", "-a.b", "a-.b", "A.b", "*.b", "a.b.", "::1",
        ] {
            assert!(!dns_name_ok(bad), "{bad}");
        }
        assert!(!dns_name_ok(&format!("{}.com", "a".repeat(250))));
        assert!(dns_name_ok("reg-1.example.com"));
        for bad in ["", "../x", "/etc/passwd", ".hidden", "A", "a/b", "a b"] {
            assert!(!credential_name_ok(bad), "{bad}");
        }
        assert!(credential_name_ok("registry.token-1"));
    }
}
