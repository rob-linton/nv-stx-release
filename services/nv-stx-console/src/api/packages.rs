//! The console's package uploads and cache (WP-D1-14 slice 7; SEAM-23 §3.16.3, §3.16.4, §3.22; the SEAM-17 §3.14.2
//! upload contract, the same one a node serves, so `nv-stxctl console packages upload` is the node's client flow).
//!
//! - `POST /v1/system/plugin-packages/uploads` (`Idempotency-Key`): reserve a session for one artifact
//!   (`UploadReservation`). A repeated key with the same body answers the same session; another body is
//!   `ERR_IDEMPOTENCY_KEY_REUSED`. At most [`MAX_SESSIONS`] live sessions, and the cache plus every live reservation stays
//!   within [`CACHE_CAPACITY_BYTES`] (OD-CON-17's default), else `ERR_LIMIT_EXCEEDED`.
//! - `GET`/`DELETE …/uploads/{pu}`: the session, or its abort. A session belongs to the administrator who reserved it;
//!   any other caller gets the concealed 404.
//! - `PUT …/uploads/{pu}/chunks/{offset}` (`nv-stx-chunk-sha256`): at most [`MAX_CHUNK_BYTES`], digest-checked before
//!   it is written; identical overlapping bytes are idempotent, different ones `MGT_UPLOAD_RANGE_CONFLICT`.
//! - `POST …/uploads/{pu}/complete` (`Idempotency-Key`): with every byte received, the console precheck runs
//!   (nv-stx3's C-PRE-1..4): `nv_stx_package::verify_target_independent`, SEAM-19 steps 2-4 and 9-14 in this console
//!   role's mode, bounded to the reserved size; steps 5-8 are `not_evaluated` (the card decides them). The verified
//!   manifest must be the reserved release (`DEP_UPLOAD_UNBOUND`). A production console refuses an unsigned or
//!   `development_only` artifact with `CON_UNSIGNED_REJECTED`; a PDK console caches it with visibility `development`.
//!   The answer is 202 with the settled session (`verified` or `failed`): the precheck runs before the answer.
//! - `GET /v1/system/package-cache`: the cache entries (`0xC00D`), each step's result as recorded and a
//!   `not_evaluated` step shown as decided on the card (nv-stx6's condition 5), never as passed.
//!
//! The precheck is never authority (INV-CON-20): it is not a verification record, and every card runs its own full
//! verification. Cached bytes: `packages/cache/<hex>.nvx` (0600, in 0700 directories), synced and renamed before the
//! entry commits; a file without an entry is removed at start, never adopted.
//!
//! A production console prechecks under its stored `S/trust` policy (WP-D3-26 task 2): steps 10-13 with that policy and
//! the console's own clock, read once per precheck, so a wrong-signer build is `DEP_SIGNER_NOT_TRUSTED` and a revoked
//! one `DEP_ARTIFACT_REVOKED`, the codes a card gives. No stored policy, or one that is not fresh (SEAM-23 INV-CON-53,
//! [`freshness`]), is no trust: step 10 refuses every artifact with `CON_UNSIGNED_REJECTED`, as before `S/trust` existed, and never
//! passes on stale trust. A PDK console is unchanged. The precheck only selects artifacts: a card never takes it for its
//! own verification (INV-CON-20).
//!
//! Interim (in the PR body): upload sessions are in memory, so a console restart drops open uploads (the client
//! reserves again); no audit record for an upload.

use std::collections::{HashMap, HashSet};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, BufReader, Read};
use std::os::unix::fs::{DirBuilderExt, FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use aws_lc_rs::digest::{Context, SHA256, digest};
use nv_stx_errors::{ErrorCode, err, mgt};
use nv_stx_mgmt_api::meta::Rfc3339Millis;
use nv_stx_mgmt_api::package::{
    ByteRange, CHUNK_SHA256_HEADER, DEFAULT_EXPIRES_IN_S, MAX_EXPIRES_IN_S, MAX_TOTAL_SIZE,
    UPLOADS_PATH, UploadFailure, UploadReservation, UploadSession, UploadState, VerificationResult,
    idempotency,
};
use nv_stx_package::{
    AdmissionMode, DepCode, DiscardSink, PrecheckPolicy, StepResult, VerifyError,
    verify_target_independent,
};
use nv_stx_types::ArtifactDigest;
use nv_stx_types::id::PackageUploadId;
use serde::Serialize;

use super::enroll::{json, now_ms};
use super::{Answer, Console, Head, entropy};

use crate::store::trust::{StoredTrust, freshness};
use crate::store::{
    CacheEntry, CacheStep, ConsoleStore, CorePrecheck, Enrollment, ROLE_PDK, Rec, TxnError,
};

/// The console's package cache (SEAM-23 §3.22).
pub(crate) const PACKAGE_CACHE_PATH: &str = "/v1/system/package-cache";
/// The largest chunk a session accepts (bounded per connection: [`super::MAX_CONNECTIONS`] × this).
pub(crate) const MAX_CHUNK_BYTES: u32 = 256 * 1024;
/// Live upload sessions at once.
const MAX_SESSIONS: usize = 4;
/// OD-CON-17's default cache capacity: the cache and every live reservation stay within it.
const CACHE_CAPACITY_BYTES: u64 = 20 * 1024 * 1024 * 1024;
/// Under the state directory.
const PACKAGES_DIR: &str = "packages";
const UPLOADS_DIR: &str = "uploads";
const CACHE_DIR: &str = "cache";

/// One upload session (in memory).
#[derive(Debug)]
struct Upload {
    owner: String,
    reservation: UploadReservation,
    /// SHA-256 of the reservation body, for idempotent replays.
    body_sha: [u8; 32],
    received: Vec<ByteRange>,
    state: UploadState,
    expires_unix_ms: u64,
    verification: Option<VerificationResult>,
    failure: Option<UploadFailure>,
}

#[derive(Debug, Default)]
struct Inner {
    sessions: HashMap<String, Upload>,
    /// (owner, `Idempotency-Key`) of a reservation → its upload ID.
    keys: HashMap<(String, String), String>,
}

/// The upload sessions and the cache directory.
#[derive(Debug)]
pub(crate) struct Packages {
    uploads: PathBuf,
    pub(super) cache: PathBuf,
    inner: Mutex<Inner>,
    /// Orders a complete's commit of a cache entry against an eviction's commit and unlink (WP-D3-29;
    /// [`super::cache_evict`]).
    pub(super) cache_lock: Mutex<()>,
}

fn private_dir(p: &Path) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(p)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The `<hex>` of a `sha256:<hex>` digest text.
fn digest_hex(artifact: &str) -> Option<&str> {
    artifact
        .strip_prefix("sha256:")
        .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

impl Packages {
    /// Opens `<state>/packages`: clears the upload area (sessions are in memory) and removes every cache file without
    /// an entry in `store` (nv-stx3's condition 3: a file whose entry never committed is never adopted).
    pub(crate) fn open(state_dir: &Path, store: &ConsoleStore) -> io::Result<Self> {
        let root = state_dir.join(PACKAGES_DIR);
        let (uploads, cache) = (root.join(UPLOADS_DIR), root.join(CACHE_DIR));
        private_dir(&uploads)?;
        private_dir(&cache)?;
        for e in fs::read_dir(&uploads)? {
            fs::remove_file(e?.path())?;
        }
        // a store refused by its poison marker replayed no cache entries: keep every cached file
        if store.refused() {
            return Ok(Self {
                uploads,
                cache,
                inner: Mutex::new(Inner::default()),
                cache_lock: Mutex::new(()),
            });
        }
        let keep: HashSet<String> = store
            .read(|e: &Enrollment| {
                e.cache
                    .iter()
                    .filter_map(|c| digest_hex(&c.artifact).map(|h| format!("{h}.nvx")))
                    .collect()
            })
            .map_err(|_| io::Error::other("the console store could not be read"))?;
        for e in fs::read_dir(&cache)? {
            let e = e?;
            if !keep.contains(e.file_name().to_string_lossy().as_ref()) {
                tracing::warn!(f.path = %e.path().display(), "removing a cached package file with no cache entry");
                fs::remove_file(e.path())?;
            }
        }
        Ok(Self {
            uploads,
            cache,
            inner: Mutex::new(Inner::default()),
            cache_lock: Mutex::new(()),
        })
    }

    fn part(&self, id: &str) -> PathBuf {
        self.uploads.join(format!("{id}.part"))
    }

    /// The cached bytes' path of the `sha256:<hex>` digest `artifact` (WP-D1-02: the deployment executor re-reads them);
    /// `None` for a digest that is not one.
    pub(crate) fn cache_file(&self, artifact: &str) -> Option<PathBuf> {
        digest_hex(artifact).map(|h| self.cache.join(format!("{h}.nvx")))
    }
}

/// The body cap of `method` `target`: a chunk's, or `None` for the router's default.
pub(crate) fn body_cap(method: &str, target: &str) -> Option<usize> {
    (method == "PUT"
        && target
            .strip_prefix(UPLOADS_PATH)
            .is_some_and(|r| r.contains("/chunks/")))
    .then(|| usize::try_from(MAX_CHUNK_BYTES).unwrap_or(usize::MAX))
}

/// Routes the package paths; `None` for any other path.
pub(super) async fn route(
    head: &Head,
    body: Vec<u8>,
    owner: String,
    console: &Arc<Console>,
) -> Option<Answer> {
    let (method, target) = (head.method.as_str(), head.target.as_str());
    if target == PACKAGE_CACHE_PATH {
        return Some(match method {
            "GET" => cache_list(console),
            _ => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
        });
    }
    let rest = target.strip_prefix(UPLOADS_PATH)?;
    let c = Arc::clone(console);
    if rest.is_empty() {
        if method != "POST" {
            return Some(Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None));
        }
        let key = match one_key(head) {
            Ok(k) => k,
            Err(code) => return Some(Answer::Problem(code, None)),
        };
        return Some(blocking(move || reserve(&c, &owner, &key, &body)).await);
    }
    let rest = rest.strip_prefix('/')?;
    let (id, tail) = rest.split_once('/').unwrap_or((rest, ""));
    if PackageUploadId::parse_text(id).is_err() {
        return Some(Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None));
    }
    let id = id.to_owned();
    Some(match (method, tail) {
        ("GET", "") => blocking(move || show(&c, &owner, &id)).await,
        ("DELETE", "") => blocking(move || abort(&c, &owner, &id)).await,
        ("POST", "complete") => {
            if let Err(code) = one_key(head) {
                return Some(Answer::Problem(code, None));
            }
            blocking(move || complete(&c, &owner, &id)).await
        }
        ("PUT", t) if t.starts_with("chunks/") => {
            let off = t
                .strip_prefix("chunks/")
                .filter(|o| !o.is_empty() && o.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|o| o.parse::<u64>().ok());
            let sha = match head.all(CHUNK_SHA256_HEADER).as_slice() {
                [one] if one.len() == 64 && one.bytes().all(|b| b.is_ascii_hexdigit()) => {
                    one.to_ascii_lowercase()
                }
                _ => return Some(Answer::Problem(mgt::MGT_FIELD_INVALID, None)),
            };
            let Some(off) = off else {
                return Some(Answer::Problem(mgt::MGT_FIELD_INVALID, None));
            };
            blocking(move || chunk(&c, &owner, &id, off, &sha, &body)).await
        }
        _ => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
    })
}

async fn blocking(f: impl FnOnce() -> Answer + Send + 'static) -> Answer {
    super::audit::blocking(f)
        .await
        .unwrap_or(Answer::Problem(err::ERR_INTERNAL, None))
}

/// The one `Idempotency-Key` (SEAM-20 §3.14).
pub(super) fn one_key(head: &Head) -> Result<String, ErrorCode> {
    match head.all("idempotency-key").as_slice() {
        [] => Err(err::ERR_IDEMPOTENCY_KEY_REQUIRED),
        [one] => idempotency(one)
            .map(str::to_owned)
            .map_err(|_| err::ERR_IDEMPOTENCY_KEY_INVALID),
        _ => Err(err::ERR_IDEMPOTENCY_KEY_INVALID),
    }
}

fn view(id: &str, u: &Upload) -> Option<UploadSession> {
    Some(UploadSession {
        upload_id: id.to_owned(),
        reservation: u.reservation.clone(),
        state: u.state,
        received: u.received.clone(),
        max_chunk_bytes: MAX_CHUNK_BYTES,
        expires_at: Rfc3339Millis::from_unix_millis(u.expires_unix_ms)?,
        verification: u.verification.clone(),
        failure: u.failure.clone(),
        operation_id: None,
    })
}

fn answer(status: u16, id: &str, u: &Upload) -> Answer {
    view(id, u).map_or(Answer::Problem(err::ERR_INTERNAL, None), |v| {
        json(status, &v)
    })
}

/// OD-CON-17's capacity rule: `size` more bytes fit when the `cached` bytes, every live reservation and `size` stay
/// within [`CACHE_CAPACITY_BYTES`]. A reservation and an import's cache commit both ask it.
fn fits(inner: &Inner, cached: u64, size: u64) -> bool {
    let reserved: u64 = inner
        .sessions
        .values()
        .filter(|u| matches!(u.state, UploadState::Open | UploadState::Completing))
        .map(|u| u.reservation.total_size)
        .sum();
    cached.saturating_add(reserved).saturating_add(size) <= CACHE_CAPACITY_BYTES
}

/// Settles every session past its expiry: `expired`, its bytes removed.
fn expire(p: &Packages, inner: &mut Inner, now: u64) {
    for (id, u) in &mut inner.sessions {
        if u.expires_unix_ms <= now
            && matches!(u.state, UploadState::Open | UploadState::Completing)
        {
            u.state = UploadState::Expired;
            let _ = fs::remove_file(p.part(id));
        }
    }
}

fn reserve(c: &Console, owner: &str, key: &str, body: &[u8]) -> Answer {
    let Some(r) = super::enroll::parse::<UploadReservation>(body) else {
        return Answer::Problem(err::ERR_MALFORMED_MESSAGE, None);
    };
    let expires_in = r.expires_in_s.unwrap_or(DEFAULT_EXPIRES_IN_S);
    if r.total_size == 0 || r.total_size > MAX_TOTAL_SIZE || expires_in > MAX_EXPIRES_IN_S {
        return Answer::Problem(mgt::MGT_FIELD_INVALID, None);
    }
    let body_sha: [u8; 32] = digest(&SHA256, body).as_ref().try_into().unwrap_or([0; 32]);
    let cached: u64 = match c
        .store
        .read(|e: &Enrollment| e.cache.iter().map(|x| x.size).sum())
    {
        Ok(n) => n,
        Err(_) => return Answer::Problem(err::ERR_DEPENDENCY_UNAVAILABLE, None),
    };
    let p = &c.packages;
    let Ok(mut inner) = p.inner.lock() else {
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    let now = now_ms();
    expire(p, &mut inner, now);
    // SEAM-20 INV-ERR-14: a replay answers the original session; the same key on another body is refused. A session
    // that settled failed, expired or aborted is replaced by a new reservation (SEAM-23 §3.17), so a re-run is retried
    if let Some(id) = inner.keys.get(&(owner.to_owned(), key.to_owned())).cloned() {
        match inner.sessions.get(&id) {
            Some(u) if u.body_sha != body_sha => {
                return Answer::Problem(err::ERR_IDEMPOTENCY_KEY_REUSED, None);
            }
            Some(u)
                if !matches!(
                    u.state,
                    UploadState::Failed | UploadState::Expired | UploadState::Aborted
                ) =>
            {
                return answer(201, &id, u);
            }
            _ => {
                inner.sessions.remove(&id);
                inner.keys.remove(&(owner.to_owned(), key.to_owned()));
            }
        }
    }
    let live = inner
        .sessions
        .values()
        .filter(|u| matches!(u.state, UploadState::Open | UploadState::Completing))
        .count();
    if live >= MAX_SESSIONS || !fits(&inner, cached, r.total_size) {
        return Answer::Problem(err::ERR_LIMIT_EXCEEDED, None);
    }
    let Ok(id) = PackageUploadId::generate(&mut entropy()) else {
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    let id = id.to_text();
    if OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(p.part(&id))
        .is_err()
    {
        return Answer::Problem(err::ERR_INTERNAL, None);
    }
    let u = Upload {
        owner: owner.to_owned(),
        reservation: r,
        body_sha,
        received: Vec::new(),
        state: UploadState::Open,
        expires_unix_ms: now.saturating_add(u64::from(expires_in).saturating_mul(1000)),
        verification: None,
        failure: None,
    };
    let a = answer(201, &id, &u);
    // an owner's settled sessions are forgotten at its next reservation, with their keys (memory stays bounded)
    inner.sessions.retain(|_, x| {
        matches!(x.state, UploadState::Open | UploadState::Completing) || x.owner != owner
    });
    let ids: HashSet<String> = inner.sessions.keys().cloned().collect();
    inner.keys.retain(|_, v| ids.contains(v));
    inner
        .keys
        .insert((owner.to_owned(), key.to_owned()), id.clone());
    inner.sessions.insert(id, u);
    a
}

fn show(c: &Console, owner: &str, id: &str) -> Answer {
    let p = &c.packages;
    let Ok(mut inner) = p.inner.lock() else {
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    expire(p, &mut inner, now_ms());
    match inner.sessions.get(id).filter(|u| u.owner == owner) {
        Some(u) => answer(200, id, u),
        None => Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None),
    }
}

fn abort(c: &Console, owner: &str, id: &str) -> Answer {
    let p = &c.packages;
    let Ok(mut inner) = p.inner.lock() else {
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    let Some(u) = inner.sessions.get_mut(id).filter(|u| u.owner == owner) else {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    };
    if matches!(u.state, UploadState::Open) {
        u.state = UploadState::Aborted;
        let _ = fs::remove_file(p.part(id));
    }
    answer(200, id, u)
}

/// Adds `[start, end)` to the sorted, disjoint `ranges`, merging what touches it.
fn merge(ranges: &mut Vec<ByteRange>, start: u64, end: u64) {
    let (mut s, mut e) = (start, end);
    ranges.retain(|r| {
        if r.end < s || r.start > e {
            true
        } else {
            s = s.min(r.start);
            e = e.max(r.end);
            false
        }
    });
    ranges.push(ByteRange { start: s, end: e });
    ranges.sort_by_key(|r| r.start);
}

fn chunk(c: &Console, owner: &str, id: &str, off: u64, sha: &str, body: &[u8]) -> Answer {
    let p = &c.packages;
    let Ok(mut inner) = p.inner.lock() else {
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    expire(p, &mut inner, now_ms());
    let Some(u) = inner.sessions.get_mut(id).filter(|u| u.owner == owner) else {
        return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
    };
    match u.state {
        UploadState::Open => {}
        UploadState::Expired | UploadState::Aborted => {
            return Answer::Problem(mgt::MGT_UPLOAD_EXPIRED, None);
        }
        _ => return Answer::Problem(err::ERR_REVISION_CONFLICT, None),
    }
    let len = u64::try_from(body.len()).unwrap_or(u64::MAX);
    let Some(end) = off
        .checked_add(len)
        .filter(|e| len > 0 && *e <= u.reservation.total_size)
    else {
        return Answer::Problem(mgt::MGT_FIELD_INVALID, None);
    };
    if hex(digest(&SHA256, body).as_ref()) != sha {
        return Answer::Problem(mgt::MGT_FIELD_INVALID, None);
    }
    let Ok(f) = OpenOptions::new().read(true).write(true).open(p.part(id)) else {
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    // bytes already received must be the same bytes
    for r in &u.received {
        let (s, e) = (r.start.max(off), r.end.min(end));
        if s >= e {
            continue;
        }
        let (Ok(a), Ok(b)) = (usize::try_from(s - off), usize::try_from(e - off)) else {
            return Answer::Problem(err::ERR_INTERNAL, None);
        };
        let mut have = vec![0u8; b - a];
        if f.read_exact_at(&mut have, s).is_err() {
            return Answer::Problem(err::ERR_INTERNAL, None);
        }
        if body.get(a..b) != Some(have.as_slice()) {
            return Answer::Problem(mgt::MGT_UPLOAD_RANGE_CONFLICT, None);
        }
    }
    if f.write_all_at(body, off).is_err() {
        return Answer::Problem(err::ERR_INTERNAL, None);
    }
    merge(&mut u.received, off, end);
    answer(200, id, u)
}

/// A reader that hashes what it yields.
struct Hashing<R> {
    inner: R,
    ctx: Context,
    n: u64,
}

impl<R: Read> Read for Hashing<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let k = self.inner.read(buf)?;
        if let Some(b) = buf.get(..k) {
            self.ctx.update(b);
        }
        self.n = self.n.saturating_add(u64::try_from(k).unwrap_or(u64::MAX));
        Ok(k)
    }
}

fn failure(code: &str, step: Option<u8>, detail: impl Into<String>) -> UploadFailure {
    UploadFailure {
        code: code.to_owned(),
        step,
        detail: detail.into(),
    }
}

/// What the precheck expects of the bytes it reads (WP-D3-29 slice 3b, nv-stx3's D329h-R1): their artifact digest and
/// exact size, and for an upload the reserved release the verified manifest must be (`None` for an import, which
/// names a digest only).
pub(super) struct Expected<'a> {
    pub(super) digest: ArtifactDigest,
    pub(super) total_size: u64,
    pub(super) release: Option<&'a UploadReservation>,
}

/// The precheck's outcome for `u`'s bytes at `path`: the cache entry, or why it failed.
fn precheck(
    now: u64,
    path: &Path,
    u: &Upload,
    pdk: bool,
    trust: Option<&StoredTrust>,
) -> Result<CacheEntry, UploadFailure> {
    let x = Expected {
        digest: u.reservation.expected_digest,
        total_size: u.reservation.total_size,
        release: Some(&u.reservation),
    };
    verify(now, path, &x, pdk, trust, "upload", &u.owner)
}

/// The trust a precheck on console `c` evaluates with: the stored `S/trust` policy on a production console, nothing on
/// a PDK console. A store that cannot be read refuses the precheck: "no policy" would be a guess.
pub(super) fn precheck_trust(c: &Console, pdk: bool) -> Result<Option<StoredTrust>, UploadFailure> {
    if pdk {
        return Ok(None);
    }
    c.store.trust().map_err(|_| {
        failure(
            "ERR_DEPENDENCY_UNAVAILABLE",
            None,
            "the trust policy could not be read",
        )
    })
}

/// The console precheck of the bytes at `path` against `x`, in this console role's mode (`pdk`: `Development` with the
/// first epoch, else `Production`): the cache entry it would commit, with `source` and `by` (the principal's text) as
/// given, or why it failed. Uploads and imports share it. `now` is the console's clock (Unix ms), read once by the
/// caller; `trust` is [`precheck_trust`]'s answer, used only in `Production` and only while fresh at `now`.
pub(super) fn verify(
    now: u64,
    path: &Path,
    x: &Expected<'_>,
    pdk: bool,
    trust: Option<&StoredTrust>,
    source: &str,
    by: &str,
) -> Result<CacheEntry, UploadFailure> {
    let total = x.total_size;
    let file = File::open(path).map_err(|_| failure("ERR_INTERNAL", None, "the upload is gone"))?;
    let mut rd = Hashing {
        inner: BufReader::new(file),
        ctx: Context::new(&SHA256),
        n: 0,
    };
    let mode = if pdk {
        AdmissionMode::Development {
            epoch: std::num::NonZeroU64::MIN,
        }
    } else {
        AdmissionMode::Production
    };
    // SEAM-23 INV-CON-53: trust that is not fresh is no trust, so step 10 refuses as with no policy (fail closed)
    let trust = trust.filter(|t| !pdk && freshness(t, now).fresh);
    let policy = PrecheckPolicy {
        mode,
        trust: trust.map(|t| &t.policy),
        now_unix_s: trust.map(|_| now / 1000),
        expected_digest: Some(x.digest),
        max_bytes: total,
    };
    let pc = match verify_target_independent(&mut rd, &policy, &mut DiscardSink) {
        Ok(pc) => pc,
        Err(VerifyError::Rejected(r)) => {
            // a production console refuses unsigned or development_only uploads with its own code (SEAM-23 §3.16.4)
            let code = if !pdk
                && matches!(
                    r.code,
                    DepCode::SignatureRequired | DepCode::DevOnlyArtifact
                ) {
                "CON_UNSIGNED_REJECTED"
            } else {
                r.code.as_str()
            };
            return Err(failure(code, Some(r.step()), r.detail));
        }
        Err(e) => {
            return Err(failure(
                "DEP_ARTIFACT_LAYOUT_INVALID",
                Some(2),
                e.to_string(),
            ));
        }
    };
    // the stream must be exactly the reserved size (a shorter file never verifies a whole container)
    let mut tail = [0u8; 1];
    if rd.read(&mut tail).map_or(true, |k| k != 0) || rd.n != total {
        return Err(failure(
            "DEP_ARTIFACT_LAYOUT_INVALID",
            Some(2),
            "bytes after the container or a size other than the reserved one",
        ));
    }
    // the verified manifest is the reserved release (SEAM-17 §3.14.2, step 1)
    let m = &pc.manifest;
    if let Some(want) = x.release
        && (m.artifact_kind != want.artifact_kind
            || m.name != want.release.package_id
            || m.release_id != want.release.release_id
            || m.version != want.release.version)
    {
        return Err(failure(
            "DEP_UPLOAD_UNBOUND",
            Some(1),
            "the verified manifest is not the reserved release",
        ));
    }
    let steps = pc
        .steps
        .iter()
        .map(|(n, r)| match r {
            StepResult::Pass => CacheStep {
                step: *n,
                result: "pass".to_owned(),
                code: None,
            },
            StepResult::Fail(d) => CacheStep {
                step: *n,
                result: "fail".to_owned(),
                code: Some(d.as_str().to_owned()),
            },
            StepResult::NotEvaluated => CacheStep {
                step: *n,
                result: "not_evaluated".to_owned(),
                code: None,
            },
        })
        .collect();
    Ok(CacheEntry {
        artifact: pc.artifact_digest.to_string(),
        stream_sha256: hex(rd.ctx.finish().as_ref()),
        size: total,
        kind: m.artifact_kind.as_str().to_owned(),
        package_id: m.name.clone(),
        release_id: m.release_id.clone(),
        version: m.version.clone(),
        precheck: CorePrecheck {
            signature_status: pc.signature_status.as_str().to_owned(),
            provenance_status: pc.provenance_status.as_str().to_owned(),
            development_only: m.development_only,
            trust_generation: pc.trust_generation,
            verified_at_unix_ms: now,
            steps,
        },
        visibility: if pdk {
            "development"
        } else {
            "global_admitted"
        }
        .to_owned(),
        pinned_by: Vec::new(),
        source: source.to_owned(),
        uploaded_by: by.to_owned(),
        imported_at_unix_ms: now,
        last_used_at_unix_ms: now,
    })
}

/// Makes `part` the cached bytes of `entry` and commits the entry; an entry already cached for the digest keeps its
/// bytes (a resume needs identical bytes), and the upload's are dropped.
fn cache(c: &Console, part: &Path, entry: CacheEntry) -> Result<CacheEntry, UploadFailure> {
    cache_with(c, part, entry, false, &|_| Vec::new()).map_err(|_| {
        failure(
            "ERR_DEPENDENCY_UNAVAILABLE",
            None,
            "the cache could not be written",
        )
    })
}

/// Why [`cache_with`] cached nothing.
#[derive(Clone, Copy, Debug)]
pub(super) enum NotCached {
    /// Refused before any record was written, with its registered code: the capacity (`ERR_LIMIT_EXCEEDED`), or the
    /// cache file step (`ERR_DEPENDENCY_UNAVAILABLE`).
    Refused(&'static str),
    /// The store did not take the batch; its outcome may be unknown.
    Unavailable,
}

/// The cache commit uploads and imports share (WP-D3-29 slice 3b, D329h-R4), under `cache_lock`:
/// - the entry decision: an entry already cached for the digest with its file at its size is kept with its bytes, and
///   `part` is dropped; otherwise `part` is fsynced, renamed to `cache/<hex>.nvx` and the cache directory fsynced;
/// - with `check_capacity`, a new entry must first [`fits`] beside the other entries and the live reservations;
/// - one store batch: the new entry (when there is one), then the records `also` builds from the entry that is cached.
///
/// A crash between the rename and the batch leaves a file with no entry, which the next start removes.
pub(super) fn cache_with(
    c: &Console,
    part: &Path,
    entry: CacheEntry,
    check_capacity: bool,
    also: &dyn Fn(&CacheEntry) -> Vec<Rec>,
) -> Result<CacheEntry, NotCached> {
    let unavailable = NotCached::Refused("ERR_DEPENDENCY_UNAVAILABLE");
    let Some(h) = digest_hex(&entry.artifact) else {
        return Err(unavailable);
    };
    let dst = c.packages.cache.join(format!("{h}.nvx"));
    // WP-D3-29: held across this commit so an eviction's commit and unlink never interleave with it
    let Ok(_cache_lock) = c.packages.cache_lock.lock() else {
        return Err(unavailable);
    };
    let done = c.store.transact(|e: &Enrollment| {
        // an entry is kept only with its file at its size; an entry whose file is gone takes these bytes and a new
        // record (no cache entry without its file)
        if let Some(have) = e.cache.iter().find(|x| x.artifact == entry.artifact)
            && fs::metadata(&dst).is_ok_and(|m| m.is_file() && m.len() == have.size)
        {
            return Ok((also(have), have.clone()));
        }
        if check_capacity {
            // the entry this one replaces (its file gone) is not counted twice
            let cached: u64 = e
                .cache
                .iter()
                .filter(|x| x.artifact != entry.artifact)
                .map(|x| x.size)
                .sum();
            let Ok(mut inner) = c.packages.inner.lock() else {
                return Err(unavailable);
            };
            expire(&c.packages, &mut inner, now_ms());
            if !fits(&inner, cached, entry.size) {
                return Err(NotCached::Refused("ERR_LIMIT_EXCEEDED"));
            }
        }
        // the bytes first, durable, then the entry: a crash between leaves a file with no entry, removed at start
        let synced = File::open(part)
            .and_then(|f| f.sync_all())
            .and_then(|()| fs::rename(part, &dst))
            .and_then(|()| File::open(&c.packages.cache).and_then(|d| d.sync_all()));
        if synced.is_err() {
            return Err(unavailable);
        }
        let mut recs = vec![Rec::Cache(entry.clone())];
        recs.extend(also(&entry));
        Ok((recs, entry.clone()))
    });
    // the cached file is never removed here: after an outcome-unknown the entry may be durable and needs its bytes;
    // if it is not, the file has no entry and the next start removes it
    let _ = fs::remove_file(part);
    done.map_err(|e| match e {
        TxnError::Refused(n) => n,
        TxnError::Store(_) => NotCached::Unavailable,
    })
}

fn complete(c: &Console, owner: &str, id: &str) -> Answer {
    let p = &c.packages;
    let snapshot = {
        let Ok(mut inner) = p.inner.lock() else {
            return Answer::Problem(err::ERR_INTERNAL, None);
        };
        expire(p, &mut inner, now_ms());
        let Some(u) = inner.sessions.get_mut(id).filter(|u| u.owner == owner) else {
            return Answer::Problem(err::ERR_CONCEALED_NOT_FOUND, None);
        };
        match u.state {
            UploadState::Open => {}
            UploadState::Expired | UploadState::Aborted => {
                return Answer::Problem(mgt::MGT_UPLOAD_EXPIRED, None);
            }
            // a repeated complete answers the session as it stands
            _ => return answer(202, id, u),
        }
        let whole = [ByteRange {
            start: 0,
            end: u.reservation.total_size,
        }];
        if u.received != whole {
            return Answer::Problem(mgt::MGT_FIELD_INVALID, None);
        }
        u.state = UploadState::Completing;
        Upload {
            owner: u.owner.clone(),
            reservation: u.reservation.clone(),
            body_sha: u.body_sha,
            received: u.received.clone(),
            state: u.state,
            expires_unix_ms: u.expires_unix_ms,
            verification: None,
            failure: None,
        }
    };
    let pdk = c.store.identity().role == ROLE_PDK;
    let part = p.part(id);
    let now = c.wall_ms();
    let outcome = precheck_trust(c, pdk)
        .and_then(|t| precheck(now, &part, &snapshot, pdk, t.as_ref()))
        .and_then(|e| cache(c, &part, e));
    if outcome.is_err() {
        let _ = fs::remove_file(&part);
    }
    let Ok(mut inner) = p.inner.lock() else {
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    let Some(u) = inner.sessions.get_mut(id) else {
        return Answer::Problem(err::ERR_INTERNAL, None);
    };
    match outcome {
        Ok(e) => {
            u.state = UploadState::Verified;
            u.verification = Some(VerificationResult {
                artifact_digest: snapshot.reservation.expected_digest,
                signature_status: e.precheck.signature_status,
                provenance_status: e.precheck.provenance_status,
                // the console never evaluates the ABI step (nv-stx3's C-PRE-2): the card decides it
                abi_basis: "not_evaluated".to_owned(),
            });
        }
        Err(f) => {
            u.state = UploadState::Failed;
            u.failure = Some(f);
        }
    }
    answer(202, id, u)
}

#[derive(Serialize)]
struct StepView<'a> {
    step: u8,
    result: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<&'a str>,
    /// `card` for a step the console did not evaluate (nv-stx6's condition 5).
    #[serde(skip_serializing_if = "Option::is_none")]
    decided_on: Option<&'static str>,
}

#[derive(Serialize)]
struct EntryView<'a> {
    #[serde(flatten)]
    entry: &'a CacheEntry,
    steps: Vec<StepView<'a>>,
}

fn cache_list(c: &Console) -> Answer {
    let entries = match c.store.read(|e: &Enrollment| e.cache.clone()) {
        Ok(v) => v,
        Err(_) => return Answer::Problem(err::ERR_DEPENDENCY_UNAVAILABLE, None),
    };
    let views: Vec<EntryView<'_>> = entries
        .iter()
        .map(|e| EntryView {
            entry: e,
            steps: e
                .precheck
                .steps
                .iter()
                .map(|s| StepView {
                    step: s.step,
                    result: &s.result,
                    code: s.code.as_deref(),
                    decided_on: (s.result == "not_evaluated").then_some("card"),
                })
                .collect(),
        })
        .collect();
    json(200, &serde_json::json!({ "items": views }))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // a test module; SEAM-01 §3.11

    use nv_stx_package::assemble::{DevPackOptions, DistInputs, dev_package_from_dist};
    use nv_stx_package::{ArtifactWriter, WriterFile, sha256};
    use nv_stx_types::ArtifactKind;
    use serde_json::json;

    use super::*;

    /// An unsigned `dev-local` core artifact, as `nv-stx-plugin pack` makes one (the `dev_pack` test's inputs).
    fn artifact() -> (Vec<u8>, UploadReservation) {
        let mut bin = vec![0u8; 64];
        bin[..4].copy_from_slice(b"\x7fELF");
        bin[4] = 2;
        bin[5] = 1;
        bin[6] = 1;
        bin[16..18].copy_from_slice(&2u16.to_le_bytes());
        bin[18..20].copy_from_slice(&183u16.to_le_bytes());
        let rec = json!({
            "schema": "nv-stx.workspace.build-record.v1", "artifact": "nv-stxctl", "package": "nv-stxctl",
            "version": "0.1.0", "artifact_class": "card", "profile": "release", "target": "aarch64-unknown-linux-gnu",
            "cpu_baseline": "neon", "features": [],
            "source": {"revision": "0123456789abcdef0123456789abcdef01234567", "dirty": false, "tree_sha256": "11".repeat(32)},
            "lockfile_sha256": "22".repeat(32), "dependency_closure_sha256": "33".repeat(32),
            "toolchain": {"rustc": "rustc 1.98.1 (48a229cea 2026-09-01)", "cargo": "cargo 1.98.1",
                          "host": "aarch64-unknown-linux-gnu", "linker": "cc"},
            "builder": {"image": "test", "network": "offline", "kind": "native-aarch64"}, "native_sdk": null,
            "binary": {"sha256": nv_stx_package::digest::hex(&sha256(&bin)), "size_bytes": bin.len(),
                       "build_id": "44".repeat(20), "elf_machine": "AArch64", "glibc_max": "GLIBC_2.34",
                       "needed": ["libc.so.6", "libgcc_s.so.1"]},
            "debug": {"path": format!(".build-id/44/{}.debug", "44".repeat(19)), "sha256": "55".repeat(32)},
            "sbom": {"sha256": "66".repeat(32)}, "unsafe_inventory": {"sha256": "77".repeat(32)},
            "checks": {"elf": "pass"}
        });
        let rec = serde_json::to_vec(&rec).unwrap();
        let (sbom, inv) = (
            b"{\"bomFormat\":\"CycloneDX\"}".to_vec(),
            b"{\"blocks\":[]}".to_vec(),
        );
        let o = DevPackOptions {
            artifact_kind: "core".into(),
            execution_class: "core".into(),
            entry_kind: "tool".into(),
            kernel_min: "6.8".into(),
            memory_bytes: 64 << 20,
            cpu_milli: 100,
            security_version: 0,
            license_spdx: "LicenseRef-nv-stx-development".into(),
            force_development_only: false,
        };
        let d = DistInputs {
            artifact: "nv-stxctl",
            binary: &bin,
            build_record: &rec,
            sbom: &sbom,
            unsafe_inventory: &inv,
        };
        let p = dev_package_from_dist(&d, &o).unwrap();
        let files: Vec<WriterFile<'_>> = p
            .files
            .iter()
            .map(|(path, mode, b)| WriterFile {
                path: path.clone(),
                mode: *mode,
                source: b,
            })
            .collect();
        let (name, release_id, version) = (
            p.manifest.name.clone(),
            p.manifest.release_id.clone(),
            p.manifest.version.clone(),
        );
        let w = ArtifactWriter::new(p.manifest, files).unwrap();
        let mut out = Vec::new();
        w.write_to(&mut out, &[]).unwrap();
        let r = UploadReservation {
            artifact_kind: ArtifactKind::Core,
            release: nv_stx_mgmt_api::package::ReleaseIdentity {
                package_id: name,
                release_id,
                version,
            },
            expected_digest: w.artifact_digest(),
            total_size: u64::try_from(out.len()).unwrap(),
            expires_in_s: None,
        };
        (out, r)
    }

    fn upload(r: UploadReservation) -> Upload {
        Upload {
            owner: "pr_x".to_owned(),
            reservation: r,
            body_sha: [0; 32],
            received: Vec::new(),
            state: UploadState::Completing,
            expires_unix_ms: u64::MAX,
            verification: None,
            failure: None,
        }
    }

    /// SEAM-23 §3.16.4 (nv-stx3's C-PRE-1): DENY, a production console refuses the unsigned artifact with
    /// `CON_UNSIGNED_REJECTED` at step 10; ALLOW, a PDK console caches it with visibility `development`, steps 5-8
    /// `not_evaluated` and every other step 2-14 `pass`, and the stream's own size and SHA-256.
    #[test]
    fn production_refuses_unsigned_and_the_pdk_role_caches_it_with_5_to_8_left_to_the_card() {
        let dir =
            std::env::temp_dir().join(format!("nvstx-console-precheck-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        private_dir(&dir).unwrap();
        let (nvx, r) = artifact();
        let path = dir.join("a.part");
        fs::write(&path, &nvx).unwrap();
        let u = upload(r.clone());

        let f = precheck(7, &path, &u, false, None).unwrap_err();
        assert_eq!(
            (f.code.as_str(), f.step),
            ("CON_UNSIGNED_REJECTED", Some(10))
        );

        let e = precheck(7, &path, &u, true, None).unwrap();
        assert_eq!(e.artifact, r.expected_digest.to_string());
        assert_eq!(e.visibility, "development");
        assert_eq!(e.size, u64::try_from(nvx.len()).unwrap());
        assert_eq!(e.stream_sha256, hex(digest(&SHA256, &nvx).as_ref()));
        assert_eq!(e.precheck.signature_status, "not_required_development");
        assert_eq!((e.imported_at_unix_ms, e.last_used_at_unix_ms), (7, 7));
        // steps 12-13 read the trust policy, which this console has none of: not evaluated, never a pass (M2)
        for s in &e.precheck.steps {
            let want = if (5..=8).contains(&s.step) || s.step == 12 || s.step == 13 {
                "not_evaluated"
            } else {
                "pass"
            };
            assert_eq!(s.result, want, "step {}", s.step);
        }
        assert_eq!(e.precheck.steps.len(), 13);

        // DENY: another reserved release is DEP_UPLOAD_UNBOUND, even though the bytes verify
        let mut other = r;
        other.release.version = "9.9.9".to_owned();
        let f = precheck(7, &path, &upload(other), true, None).unwrap_err();
        assert_eq!(f.code, "DEP_UPLOAD_UNBOUND");
        let _ = fs::remove_dir_all(&dir);
    }

    const PRE_RELEASE_POLICY: &str =
        include_str!("../../../../packaging/trust/pre-release.trust-policy.json");
    const PRE_RELEASE_SIGNED: &[u8] = include_bytes!(
        "../../../../crates/nv-stx-package/tests/data/production-roots/signed-pre-release.nvx"
    );
    const PRODUCTION_SIGNED: &[u8] = include_bytes!(
        "../../../../crates/nv-stx-package/tests/data/production-roots/signed-production.nvx"
    );
    const WRONG_KEY_SIGNED: &[u8] = include_bytes!(
        "../../../../crates/nv-stx-package/tests/data/production-roots/signed-wrong-key.nvx"
    );

    fn pre_release() -> nv_stx_package::trust::TrustPolicy {
        nv_stx_package::trust::TrustPolicy::from_json(PRE_RELEASE_POLICY.as_bytes()).unwrap()
    }

    /// `p` as `S/trust` stored it, synced when its trust timestamp was issued.
    fn stored(p: nv_stx_package::trust::TrustPolicy) -> StoredTrust {
        let synced = p.freshness.issued_at_s * 1000;
        StoredTrust::new(PRE_RELEASE_POLICY.as_bytes().to_vec(), p, synced)
    }

    /// The production console's import precheck of `nvx` at `now` (Unix ms) under `trust`.
    fn import_precheck(
        tag: &str,
        nvx: &[u8],
        now: u64,
        trust: Option<&StoredTrust>,
    ) -> Result<CacheEntry, UploadFailure> {
        let dir = std::env::temp_dir().join(format!("nvstx-console-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        private_dir(&dir).unwrap();
        let path = dir.join("a.part");
        fs::write(&path, nvx).unwrap();
        let size = u64::try_from(nvx.len()).unwrap();
        let digest =
            super::super::import::manifest_digest(&mut File::open(&path).unwrap(), size).unwrap();
        let x = Expected {
            digest,
            total_size: size,
            release: None,
        };
        let r = verify(now, &path, &x, false, trust, "import", "pr_x");
        let _ = fs::remove_dir_all(&dir);
        r
    }

    /// WP-D3-26 task 2, console half: a production console prechecks under its stored `S/trust` policy.
    /// ALLOW: the pre-release-signed artifact under the pre-release policy is cached with both statuses `verified` and
    /// steps 12-13 run. DENY: a production-signed (wrong signer) and a wrong-key build are `DEP_SIGNER_NOT_TRUSTED` at
    /// step 10, a revoked digest `DEP_ARTIFACT_REVOKED`, the codes a card gives.
    #[test]
    fn production_precheck_admits_the_trusted_signer_and_refuses_wrong_signer_and_revoked() {
        let t = stored(pre_release());
        let now = (t.policy.freshness.issued_at_s + 3600) * 1000;

        let e = import_precheck("allow", PRE_RELEASE_SIGNED, now, Some(&t)).unwrap();
        assert_eq!(
            (
                e.precheck.signature_status.as_str(),
                e.precheck.provenance_status.as_str()
            ),
            ("verified", "verified")
        );
        assert_eq!(e.visibility, "global_admitted");
        assert_eq!(e.precheck.trust_generation, t.generation);
        for s in &e.precheck.steps {
            let want = if (5..=8).contains(&s.step) {
                "not_evaluated"
            } else {
                "pass"
            };
            assert_eq!(s.result, want, "step {}", s.step);
        }

        for (what, nvx) in [
            ("wrong-signer", PRODUCTION_SIGNED),
            ("wrong-key", WRONG_KEY_SIGNED),
        ] {
            let f = import_precheck(what, nvx, now, Some(&t)).unwrap_err();
            assert_eq!(
                (f.code.as_str(), f.step),
                ("DEP_SIGNER_NOT_TRUSTED", Some(10)),
                "{what}: {}",
                f.detail
            );
        }

        let mut revoked = pre_release();
        revoked
            .freshness
            .revoked_digests
            .push(e.artifact.parse().unwrap());
        let r = stored(revoked);
        let f = import_precheck("revoked", PRE_RELEASE_SIGNED, now, Some(&r)).unwrap_err();
        assert_eq!(f.code, "DEP_ARTIFACT_REVOKED", "{}", f.detail);
    }

    /// SEAM-23 INV-CON-53: DENY, trust that is not fresh (past `freshness_max_age_s` since the sync) is no trust, so the
    /// trusted signer is refused at step 10 exactly as with no stored policy; its control, one millisecond earlier, passes.
    #[test]
    fn production_precheck_on_stale_or_absent_trust_fails_closed_at_step_10() {
        let t = stored(pre_release());
        let stale = t.synced_at_ms + u64::from(t.policy.freshness_max_age_s) * 1000;
        assert!(import_precheck("fresh", PRE_RELEASE_SIGNED, stale - 1, Some(&t)).is_ok());
        for (what, trust) in [("stale", Some(&t)), ("absent", None)] {
            let f = import_precheck(what, PRE_RELEASE_SIGNED, stale, trust).unwrap_err();
            assert_eq!(
                (f.code.as_str(), f.step),
                ("CON_UNSIGNED_REJECTED", Some(10)),
                "{what}"
            );
        }
    }

    /// A served console (PDK role, as `init` makes it) whose package routes the tests call directly.
    fn served(tag: &str) -> (std::path::PathBuf, Arc<Console>) {
        let d = crate::store::tests::scratch(tag);
        crate::init(
            &d,
            "root-admin",
            b"correct horse battery staple",
            nv_stx_auth::local::PasswordPolicy::FLOOR,
        )
        .unwrap();
        let (c, _, _) = crate::prepare_serving(
            &d,
            "127.0.0.1:0".parse().unwrap(),
            Some("localhost"),
            nv_stx_auth::local::PasswordPolicy::FLOOR,
        )
        .unwrap();
        (d, c)
    }

    fn session(a: Answer, want: u16) -> UploadSession {
        match a {
            Answer::Json(st, b) if st == want => serde_json::from_slice(&b).unwrap(),
            Answer::Json(st, b) => panic!("{st}: {}", String::from_utf8_lossy(&b)),
            Answer::Problem(code, _) => panic!("problem {code:?}"),
            _ => panic!("no answer"),
        }
    }

    /// Reserves under `key` (201), sends `bytes` in chunks and completes (202): the settled session.
    fn upload_with(c: &Console, key: &str, r: &UploadReservation, bytes: &[u8]) -> UploadSession {
        let s = session(
            reserve(c, "pr_x", key, &serde_json::to_vec(r).unwrap()),
            201,
        );
        let max = usize::try_from(MAX_CHUNK_BYTES).unwrap();
        for (i, piece) in bytes.chunks(max).enumerate() {
            let off = u64::try_from(i * max).unwrap();
            let sha = hex(digest(&SHA256, piece).as_ref());
            session(chunk(c, "pr_x", &s.upload_id, off, &sha, piece), 200);
        }
        session(complete(c, "pr_x", &s.upload_id), 202)
    }

    /// The XO's M1 of #1379 (SEAM-23 §3.17): a key whose session settled failed or aborted gets a new reservation, so a
    /// re-run is retried rather than answered with the old outcome; a key whose session is verified still replays it.
    #[test]
    fn a_failed_or_aborted_upload_is_reserved_again_and_a_verified_one_replays() {
        let (d, c) = served("pkg-retry");
        let (nvx, r) = artifact();
        let mut bad = nvx.clone();
        let at = bad.windows(4).position(|w| w == b"\x7fELF").unwrap();
        bad[at + 20] ^= 1;
        let key = "ik_test_retry_0000000001";
        let failed = upload_with(&c, key, &r, &bad);
        assert_eq!(failed.state, UploadState::Failed);
        assert_eq!(
            failed.failure.as_ref().map(|f| f.code.as_str()),
            Some("DEP_ARTIFACT_DIGEST_MISMATCH")
        );
        // the same key and body again: a new session, open, not the failed one
        let again = upload_with(&c, key, &r, &nvx);
        assert_ne!(again.upload_id, failed.upload_id);
        assert_eq!(again.state, UploadState::Verified);
        // a verified session replays (SEAM-20 INV-ERR-14)
        let replay = session(
            reserve(&c, "pr_x", key, &serde_json::to_vec(&r).unwrap()),
            201,
        );
        assert_eq!(
            (replay.upload_id.as_str(), replay.state),
            (again.upload_id.as_str(), UploadState::Verified)
        );
        // aborted: reserved again under the same key
        let k2 = "ik_test_retry_0000000002";
        let s = session(
            reserve(&c, "pr_x", k2, &serde_json::to_vec(&r).unwrap()),
            201,
        );
        assert_eq!(
            session(abort(&c, "pr_x", &s.upload_id), 200).state,
            UploadState::Aborted
        );
        let s2 = session(
            reserve(&c, "pr_x", k2, &serde_json::to_vec(&r).unwrap()),
            201,
        );
        assert_ne!(s2.upload_id, s.upload_id);
        assert_eq!(s2.state, UploadState::Open);
        let _ = fs::remove_dir_all(&d);
    }

    const PRODUCTION_POLICY: &str =
        include_str!("../../../../packaging/trust/production.trust-policy.json");

    /// A production console whose store holds `policy` (fresh for a year from now: the fixture's freshness is moved
    /// so the test does not expire with the committed timestamp; the console never checks it against an envelope yet).
    fn production_console(tag: &str, policy: &str) -> (std::path::PathBuf, Arc<Console>) {
        let d = crate::store::tests::scratch(tag);
        crate::init_with_role(
            &d,
            "root-admin",
            b"correct horse battery staple",
            nv_stx_auth::local::PasswordPolicy::FLOOR,
            crate::store::ROLE_PRODUCTION,
        )
        .unwrap();
        let (c, _, _) = crate::prepare_serving(
            &d,
            "127.0.0.1:0".parse().unwrap(),
            Some("localhost"),
            nv_stx_auth::local::PasswordPolicy::FLOOR,
        )
        .unwrap();
        let mut p = nv_stx_package::trust::TrustPolicy::from_json(policy.as_bytes()).unwrap();
        let now = c.wall_ms();
        p.freshness.expires_at_s = now / 1000 + 365 * 86_400;
        let t = StoredTrust::new(policy.as_bytes().to_vec(), p, now);
        let audit = crate::store::AuditRecord {
            kind: "test.trust".to_owned(),
            at_unix_ms: now,
            principal: None,
            grant: None,
            device_authorization: None,
            node_id: None,
            outcome: String::new(),
            target_principal: None,
            action: None,
        };
        c.store.change_trust(|_| Ok::<_, ()>((t, audit))).unwrap();
        (d, c)
    }

    /// The reservation of `nvx` (a fixture of the production signing roots) and the reservation key nv-stxctl derives
    /// for exactly these bytes.
    fn reservation_and_key(nvx: &[u8]) -> (UploadReservation, String) {
        // the reservation names the release the manifest declares, read from the container whatever its signatures
        let dir = std::env::temp_dir().join(format!("nvstx-console-upkey-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        private_dir(&dir).unwrap();
        let path = dir.join("m.part");
        fs::write(&path, nvx).unwrap();
        let size = u64::try_from(nvx.len()).unwrap();
        let digest =
            super::super::import::manifest_digest(&mut File::open(&path).unwrap(), size).unwrap();
        let mut rd = BufReader::new(File::open(&path).unwrap());
        let pc = verify_target_independent(
            &mut rd,
            &PrecheckPolicy {
                mode: AdmissionMode::Development {
                    epoch: std::num::NonZeroU64::MIN,
                },
                trust: None,
                now_unix_s: None,
                expected_digest: Some(digest),
                max_bytes: size,
            },
            &mut DiscardSink,
        )
        .unwrap();
        let _ = fs::remove_dir_all(&dir);
        let m = pc.manifest;
        let r = UploadReservation {
            artifact_kind: m.artifact_kind,
            release: nv_stx_mgmt_api::package::ReleaseIdentity {
                package_id: m.name,
                release_id: m.release_id,
                version: m.version,
            },
            expected_digest: digest,
            total_size: size,
            expires_in_s: None,
        };
        let mut stream = [0u8; 32];
        stream.copy_from_slice(digest_of(nvx).as_ref());
        let key = nv_stx_mgmt_api::package::reserve_idempotency_key(
            &nv_stx_mgmt_api::package::UploadBytes {
                digest: &r.expected_digest,
                total_size: r.total_size,
                stream_sha256: &stream,
            },
        );
        (r, key)
    }

    fn digest_of(b: &[u8]) -> aws_lc_rs::digest::Digest {
        digest(&SHA256, b)
    }

    /// S4.26 F1 (the XO's order, security class): the production-signed and the wrong-key builds of one release share
    /// the artifact digest and the size, and differ only in their signatures. With nv-stxctl's keys, which bind the
    /// stream's SHA-256:
    /// - ALLOW: the signed upload verifies (`verified`/`verified`) and is cached;
    /// - DENY: the wrong-key upload after it gets its own reservation and its own verdict, `DEP_SIGNER_NOT_TRUSTED` at
    ///   step 10, never the signed session's `verified` (the digest-only key replayed it);
    /// - the cache holds the signed bytes only, and in the other order the signed upload still verifies.
    #[test]
    fn a_wrong_key_build_never_replays_the_signed_upload_and_gets_its_own_verdict() {
        let (d, c) = production_console("pkg-upkey", PRODUCTION_POLICY);
        let (r, signed_key) = reservation_and_key(PRODUCTION_SIGNED);
        let (r2, wrong_key) = reservation_and_key(WRONG_KEY_SIGNED);
        assert_eq!(
            (r.expected_digest, r.total_size),
            (r2.expected_digest, r2.total_size),
            "the two builds share the digest and the size"
        );
        assert_ne!(signed_key, wrong_key);

        let s = upload_with(&c, &signed_key, &r, PRODUCTION_SIGNED);
        assert_eq!(s.state, UploadState::Verified, "{:?}", s.failure);
        let v = s.verification.unwrap();
        assert_eq!(
            (v.signature_status.as_str(), v.provenance_status.as_str()),
            ("verified", "verified")
        );

        let w = upload_with(&c, &wrong_key, &r2, WRONG_KEY_SIGNED);
        assert_ne!(
            w.upload_id, s.upload_id,
            "its own reservation, not a replay"
        );
        assert_eq!(w.state, UploadState::Failed);
        let f = w.failure.unwrap();
        assert_eq!(
            (f.code.as_str(), f.step),
            ("DEP_SIGNER_NOT_TRUSTED", Some(10))
        );

        let cached = c.store.read(|e: &Enrollment| e.cache.clone()).unwrap();
        assert_eq!(cached.len(), 1);
        let file = c.packages.cache.join(format!(
            "{}.nvx",
            digest_hex(&r.expected_digest.to_string()).unwrap()
        ));
        assert_eq!(fs::read(&file).unwrap(), PRODUCTION_SIGNED);
        let _ = fs::remove_dir_all(&d);

        // the other order: the wrong-key build first, then the signed one still verifies under its own key
        let (d, c) = production_console("pkg-upkey-rev", PRODUCTION_POLICY);
        let w = upload_with(&c, &wrong_key, &r2, WRONG_KEY_SIGNED);
        assert_eq!(w.state, UploadState::Failed);
        let s = upload_with(&c, &signed_key, &r, PRODUCTION_SIGNED);
        assert_eq!(s.state, UploadState::Verified, "{:?}", s.failure);
        let _ = fs::remove_dir_all(&d);
    }

    /// The XO's M3 of #1379: no cache entry without its file. An entry whose file is gone (as after a store
    /// outcome-unknown) is not trusted: the next upload of that digest restores the bytes and the entry.
    #[test]
    fn an_entry_whose_file_is_gone_takes_the_next_uploads_bytes() {
        let (d, c) = served("pkg-repair");
        let (nvx, r) = artifact();
        assert_eq!(
            upload_with(&c, "ik_test_repair_000000001", &r, &nvx).state,
            UploadState::Verified
        );
        let file = c.packages.cache.join(format!(
            "{}.nvx",
            digest_hex(&r.expected_digest.to_string()).unwrap()
        ));
        assert_eq!(fs::read(&file).unwrap(), nvx);
        fs::remove_file(&file).unwrap();
        assert_eq!(
            upload_with(&c, "ik_test_repair_000000002", &r, &nvx).state,
            UploadState::Verified
        );
        assert_eq!(fs::read(&file).unwrap(), nvx, "the bytes are back");
        let n = c.store.read(|e: &Enrollment| e.cache.len()).unwrap();
        assert_eq!(n, 1, "one entry, never two for a digest");
        let _ = fs::remove_dir_all(&d);
    }
}
