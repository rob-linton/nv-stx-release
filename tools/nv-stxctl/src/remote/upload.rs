//! `plugins upload <file.nvx> [--resume <upload_id>]` (SEAM-17 §3.14.2, §3.24.1; WP-D0-07 S1.7 PR-3).
//!
//! - **The reservation comes from the artifact**, never from flags: entry 1 must be `nvx-layout` = `nvx 1\n` and entry 2
//!   `manifest.json` (`schemas/formats/artifact-container.v1.md` §2); `expected_digest` is `sha256:` + the hex SHA-256
//!   of the manifest entry's bytes (§3); `artifact_kind`, `name`, `version` and `release_id` are the manifest's, and
//!   `total_size` is the file's length. The agent verifies everything; this reader only refuses what it cannot read.
//! - **Flow:** reserve under an `Idempotency-Key` derived from the digest (a retried run replays the same session),
//!   or with `--resume` read the session and require its digest and size to be this file's; send the ranges the
//!   server's `received` does not cover, each read from the file at its offset; complete; poll until the state is
//!   not `completing`.
//! - **Output:** one progress line per step on stderr; the final session JSON on stdout, unchanged.
//! - **Exit:** 0 only when `verified`; `failed` exits by its code's SEAM-20 kind (else 1); a problem document by its
//!   kind; still `completing` after [`POLL_CAP`] is 17, accepted but not complete.

use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{Context, SHA256, digest};
use nv_stx_errors::map::cli::{EXIT_ACCEPTED, exit_code};
use nv_stx_errors::{Effect, mgt, registry};
use nv_stx_identity::tls::mgmt::MgmtPin;
use nv_stx_mgmt_api::health::RequestError;
use nv_stx_mgmt_api::package::{
    MAX_TOTAL_SIZE, ReleaseIdentity, UploadBytes, UploadClient, UploadReservation, UploadSession,
    UploadState, complete_idempotency_key, missing_chunks, reserve_idempotency_key,
};
use nv_stx_types::{ArtifactDigest, ArtifactKind};

use super::{
    EXIT_INTERNAL, EXIT_USAGE, Failure, Remote, code_exit, exchange, print_body, print_identity,
    problem_exit, report_failure, request_error, transport_exit,
};

/// Where an upload's requests go (WP-D1-14): a node's management API (`plugins upload`) or the console's
/// (`console packages upload`), which serve the same SEAM-17 §3.14.2 contract. Each `send` is one verified connection.
pub(crate) trait Link {
    /// Sends one request.
    fn send(&self, parts: &[&[u8]]) -> Result<(u16, Vec<u8>), Failure>;
    /// Reports a transport failure on stderr.
    fn failed(&self, f: &Failure, err: &mut dyn Write);
    /// Names the verified peer on stderr, once.
    fn identify(&self, err: &mut dyn Write);
    /// Prints a response body as `--output` says.
    fn body(&self, body: &[u8], out: &mut dyn Write);
}

/// A node's management API, pinned by its `MK`.
pub(super) struct NodeLink<'a> {
    pub(super) r: &'a Remote,
    pub(super) pin: MgmtPin,
}

impl Link for NodeLink<'_> {
    fn send(&self, parts: &[&[u8]]) -> Result<(u16, Vec<u8>), Failure> {
        exchange(self.r, self.pin, parts)
    }
    fn failed(&self, f: &Failure, mut err: &mut dyn Write) {
        report_failure(self.r, f, &mut err);
    }
    fn identify(&self, mut err: &mut dyn Write) {
        print_identity(self.r, self.pin, &mut err);
    }
    fn body(&self, body: &[u8], mut out: &mut dyn Write) {
        print_body(self.r, body, &mut out);
    }
}

/// The first entry's exact content (container §2 row 1).
const LAYOUT: &[u8] = b"nvx 1\n";
/// The manifest entry's bound (container §2 row 2).
const MAX_MANIFEST: u64 = 1 << 20;
/// The largest chunk sent, whatever the server's `max_chunk_bytes` (SEAM-17's 8 MiB default): a chunk is held in
/// memory once.
const CHUNK_CAP: u32 = 8 * 1024 * 1024;
/// The interval between two reads of a `completing` session.
const POLL_INTERVAL: Duration = Duration::from_millis(250);
/// How long a `completing` session is waited for.
pub(crate) const POLL_CAP: Duration = Duration::from_secs(300);

/// SHA-256 of the first `total` bytes of `file`, which must be exactly that long; `None` if it cannot be read.
fn stream_sha256(file: &File, total: u64) -> Option<[u8; 32]> {
    let mut ctx = Context::new(&SHA256);
    let mut buf = vec![0u8; 1 << 20];
    let mut at = 0u64;
    while at < total {
        let n = usize::try_from((total - at).min(1 << 20)).ok()?;
        let piece = buf.get_mut(..n)?;
        file.read_exact_at(piece, at).ok()?;
        ctx.update(piece);
        at += u64::try_from(n).ok()?;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    Some(out)
}

/// SHA-256 of `b`.
fn sha256(b: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest(&SHA256, b).as_ref());
    out
}

/// The NUL-terminated text of a ustar header field.
fn field(h: &[u8; 512], at: std::ops::Range<usize>) -> &[u8] {
    let f = h.get(at).unwrap_or_default();
    f.get(..f.iter().position(|&b| b == 0).unwrap_or(f.len()))
        .unwrap_or_default()
}

/// An octal ustar number (spaces and NULs around it allowed).
fn octal(f: &[u8]) -> Option<u64> {
    let t = f.trim_ascii();
    if t.is_empty() {
        return None;
    }
    t.iter().try_fold(0u64, |n, &c| {
        let d = matches!(c, b'0'..=b'7').then(|| u64::from(c - b'0'))?;
        n.checked_mul(8)?.checked_add(d)
    })
}

/// The next entry of the container: it must be the regular file `want`, at most `cap` bytes.
fn entry(rd: &mut impl Read, want: &str, cap: u64) -> Result<Vec<u8>, String> {
    let mut h = [0u8; 512];
    rd.read_exact(&mut h)
        .map_err(|_| format!("the container ends before {want}"))?;
    if h.get(257..263) != Some(b"ustar\0".as_slice()) || !matches!(h[156], b'0' | 0) {
        return Err(format!("{want} is not a ustar regular-file entry"));
    }
    let (name, prefix) = (field(&h, 0..100), field(&h, 345..500));
    let path = if prefix.is_empty() {
        name.to_vec()
    } else {
        [prefix, b"/", name].concat()
    };
    if path != want.as_bytes() {
        return Err(format!(
            "the entry {} stands where {want} must",
            String::from_utf8_lossy(&path)
        ));
    }
    let size = octal(field(&h, 124..136))
        .filter(|&s| s <= cap)
        .ok_or_else(|| format!("{want}: no size, or more than {cap} bytes"))?;
    let mut data = vec![0u8; usize::try_from(size).map_err(|_| format!("{want}: too large"))?];
    rd.read_exact(&mut data)
        .map_err(|_| format!("the container ends inside {want}"))?;
    // the zero padding up to the next 512-byte block
    let pad = (512 - size % 512) % 512;
    let skipped = io::copy(&mut rd.by_ref().take(pad), &mut io::sink())
        .map_err(|e| format!("{want}: {e}"))?;
    if skipped != pad {
        return Err(format!("the container ends inside {want}"));
    }
    Ok(data)
}

/// The artifact at `path` and the reservation it names.
///
/// # Errors
/// A message naming the file.
pub(crate) fn read_artifact(path: &Path) -> Result<(File, UploadReservation), String> {
    read_manifest(path).map(|(file, reservation, _)| (file, reservation))
}

/// [`read_artifact`], also returning the parsed `manifest.json` (`plugins import-dir` reads a profile's pins from it).
///
/// # Errors
/// A message naming the file.
pub(crate) fn read_manifest(
    path: &Path,
) -> Result<(File, UploadReservation, serde_json::Value), String> {
    let shown = path.display();
    let file = File::open(path).map_err(|e| format!("cannot read {shown}: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot read {shown}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{shown} is not a regular file"));
    }
    let total_size = meta.len();
    if total_size == 0 || total_size > MAX_TOTAL_SIZE {
        return Err(format!(
            "{shown}: {total_size} bytes; an artifact holds 1 to {MAX_TOTAL_SIZE} bytes"
        ));
    }
    let mut rd = BufReader::new(&file);
    let layout = entry(&mut rd, "nvx-layout", 64).map_err(|e| format!("{shown}: {e}"))?;
    if layout != LAYOUT {
        return Err(format!("{shown}: not an nvx 1 container"));
    }
    let manifest =
        entry(&mut rd, "manifest.json", MAX_MANIFEST).map_err(|e| format!("{shown}: {e}"))?;
    // artifact-container.v1.md §3: the artifact digest is the SHA-256 of the manifest entry's bytes
    let expected_digest = ArtifactDigest(sha256(&manifest));
    let m: serde_json::Value = serde_json::from_slice(&manifest)
        .map_err(|_| format!("{shown}: manifest.json is not JSON"))?;
    let text = |k: &str| {
        m.get(k)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| format!("{shown}: manifest.json has no string `{k}`"))
    };
    let artifact_kind = m
        .get("artifact_kind")
        .cloned()
        .and_then(|v| serde_json::from_value::<ArtifactKind>(v).ok())
        .ok_or_else(|| format!("{shown}: manifest.json has no known `artifact_kind`"))?;
    let reservation = UploadReservation {
        artifact_kind,
        release: ReleaseIdentity {
            package_id: text("name")?,
            release_id: text("release_id")?,
            version: text("version")?,
        },
        expected_digest,
        total_size,
        expires_in_s: None,
    };
    Ok((file, reservation, m))
}

fn state_name(s: UploadState) -> &'static str {
    match s {
        UploadState::Open => "open",
        UploadState::Completing => "completing",
        UploadState::Verified => "verified",
        UploadState::Failed => "failed",
        UploadState::Aborted => "aborted",
        UploadState::Expired => "expired",
    }
}

/// One upload's requests, each on its own verified connection.
struct Flow<'a, O, E> {
    link: &'a dyn Link,
    client: &'a UploadClient<'a>,
    out: &'a mut O,
    err: &'a mut E,
    identified: bool,
}

/// A step's result; `Err` is the exit code.
type Step<T> = Result<T, u8>;

impl<O: Write, E: Write> Flow<'_, O, E> {
    fn built(&mut self, b: Result<String, RequestError>) -> Step<String> {
        b.map_err(|e| {
            let _ = writeln!(
                self.err,
                "nv-stxctl: {}",
                request_error(e, self.client.host_header)
            );
            EXIT_USAGE
        })
    }

    /// Sends `parts`; a 2xx must carry an upload session, which comes back with its body.
    fn ask(&mut self, parts: &[&[u8]], mutation: bool) -> Step<(UploadSession, Vec<u8>)> {
        let (status, body) = self.link.send(parts).map_err(|f| {
            self.link.failed(&f, self.err);
            transport_exit(&f, mutation)
        })?;
        if !self.identified {
            self.link.identify(self.err);
            self.identified = true;
        }
        if !(200..300).contains(&status) {
            self.link.body(&body, self.out);
            let _ = writeln!(self.err, "HTTP {status}");
            return Err(problem_exit(&body));
        }
        match serde_json::from_slice::<UploadSession>(&body) {
            Ok(s) => Ok((s, body)),
            Err(_) => {
                let _ = writeln!(
                    self.err,
                    "nv-stxctl: HTTP {status} without an upload session"
                );
                Err(EXIT_INTERNAL)
            }
        }
    }

    /// The final session, as `--output` says (S6-R9).
    fn finish(&mut self, body: &[u8]) {
        self.link.body(body, self.out);
    }

    fn go(&mut self, file: &File, want: &UploadReservation, resume: Option<&str>) -> Step<u8> {
        let digest = want.expected_digest;
        let total = want.total_size;
        // S4.26 F1: the keys bind these very bytes, not only the artifact digest the signed and unsigned builds share
        let Some(stream) = stream_sha256(file, total) else {
            let _ = writeln!(self.err, "nv-stxctl: cannot read the artifact");
            return Err(EXIT_USAGE);
        };
        let bytes = UploadBytes {
            digest: &digest,
            total_size: total,
            stream_sha256: &stream,
        };
        let (mut session, mut body) = match resume {
            Some(id) => {
                let req = self.built(self.client.session(id))?;
                let (s, b) = self.ask(&[req.as_bytes()], false)?;
                // Per SEAM-17 §3.14.2, a resume continues only a session reserved for these very bytes
                if s.reservation.expected_digest != digest || s.reservation.total_size != total {
                    let _ = writeln!(
                        self.err,
                        "nv-stxctl: {id} was reserved for {} ({} bytes), not for this file ({digest}, {total} bytes)",
                        s.reservation.expected_digest, s.reservation.total_size
                    );
                    return Err(EXIT_USAGE);
                }
                (s, b)
            }
            None => {
                let json = serde_json::to_string(want).map_err(|_| EXIT_INTERNAL)?;
                // SEAM-20 INV-ERR-14: the key is these bytes', so a retried run replays the same reservation and another
                // build of the same artifact digest gets its own (S4.26 F1, F2)
                let req =
                    self.built(self.client.reserve(&reserve_idempotency_key(&bytes), &json))?;
                self.ask(&[req.as_bytes()], true)?
            }
        };
        let id = session.upload_id.clone();
        let _ = writeln!(self.err, "upload {id}: {}", state_name(session.state));
        let mut completed = false;
        let mut deadline = None;
        loop {
            match session.state {
                UploadState::Open if !completed => {
                    // the plan comes from the server's `received`, never from local state
                    let plan = missing_chunks(
                        total,
                        &session.received,
                        session.max_chunk_bytes.min(CHUNK_CAP),
                    );
                    for range in plan {
                        let len = range.end.saturating_sub(range.start);
                        let mut buf = vec![0u8; usize::try_from(len).map_err(|_| EXIT_INTERNAL)?];
                        if let Err(e) = file.read_exact_at(&mut buf, range.start) {
                            let _ = writeln!(self.err, "nv-stxctl: cannot read the artifact: {e}");
                            return Err(EXIT_USAGE);
                        }
                        let head = self.built(self.client.chunk_head(
                            &id,
                            range.start,
                            &sha256(&buf),
                            len,
                        ))?;
                        let (sent, _) = self.ask(&[head.as_bytes(), &buf], true)?;
                        let covered: u64 = sent
                            .received
                            .iter()
                            .map(|r| r.end.saturating_sub(r.start))
                            .sum();
                        let _ = writeln!(
                            self.err,
                            "upload {id}: sent bytes {}..{}; {covered} of {total} received",
                            range.start, range.end
                        );
                    }
                    let req =
                        self.built(self.client.complete(&id, &complete_idempotency_key(&bytes)))?;
                    (session, body) = self.ask(&[req.as_bytes()], true)?;
                    completed = true;
                    let _ = writeln!(
                        self.err,
                        "upload {id}: complete: {}",
                        state_name(session.state)
                    );
                }
                UploadState::Open => {
                    self.finish(&body);
                    let _ = writeln!(self.err, "nv-stxctl: {id} is still open after complete");
                    return Err(EXIT_INTERNAL);
                }
                UploadState::Completing => {
                    let until = *deadline.get_or_insert_with(|| Instant::now() + POLL_CAP);
                    if Instant::now() >= until {
                        self.finish(&body);
                        let _ = writeln!(
                            self.err,
                            "upload {id}: still completing after {} s; `plugins uploads show {id}` reads the outcome",
                            POLL_CAP.as_secs()
                        );
                        // SEAM-20 INV-ERR-26: an accepted completion is never reported as completed
                        return Err(EXIT_ACCEPTED);
                    }
                    std::thread::sleep(POLL_INTERVAL);
                    let req = self.built(self.client.session(&id))?;
                    (session, body) = self.ask(&[req.as_bytes()], false)?;
                }
                UploadState::Verified => {
                    self.finish(&body);
                    // SEAM-17 INV-MGT-15: success is verified staging only; nothing was installed or activated
                    let _ = writeln!(
                        self.err,
                        "upload {id}: verified; {digest} is staged, not installed"
                    );
                    return Ok(0);
                }
                UploadState::Failed => {
                    self.finish(&body);
                    let code = session.failure.as_ref().map_or("", |f| f.code.as_str());
                    let _ = writeln!(self.err, "upload {id}: failed: {code}");
                    return Err(code_exit(code));
                }
                UploadState::Expired | UploadState::Aborted => {
                    self.finish(&body);
                    let _ = writeln!(self.err, "upload {id}: {}", state_name(session.state));
                    return Err(registry::lookup(mgt::MGT_UPLOAD_EXPIRED)
                        .and_then(|e| exit_code(e.kind(), Effect::None))
                        .unwrap_or(EXIT_INTERNAL));
                }
            }
        }
    }
}

/// Uploads `file` to a node, or resumes the session `resume` with it.
pub(super) fn run(
    r: &Remote,
    pin: MgmtPin,
    client: &UploadClient<'_>,
    file: &Path,
    resume: Option<&str>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    run_over(&NodeLink { r, pin }, client, file, resume, out, err)
}

/// Uploads `file` over `link`, or resumes the session `resume` with it.
pub(crate) fn run_over(
    link: &dyn Link,
    client: &UploadClient<'_>,
    file: &Path,
    resume: Option<&str>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let (f, want) = match read_artifact(file) {
        Ok(a) => a,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return EXIT_USAGE;
        }
    };
    open(
        Flow {
            link,
            client,
            out,
            err,
            identified: false,
        },
        &f,
        &want,
        resume,
    )
}

/// Uploads the already opened artifact `file`, whose reservation `want` was read from it, over `link` (`plugins
/// import-dir` over a node's [`NodeLink`], `console packages import-dir` over the console's).
pub(crate) fn run_open_over(
    link: &dyn Link,
    client: &UploadClient<'_>,
    file: &File,
    want: &UploadReservation,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    open(
        Flow {
            link,
            client,
            out,
            err,
            identified: false,
        },
        file,
        want,
        None,
    )
}

fn open<O: Write, E: Write>(
    mut flow: Flow<'_, O, E>,
    f: &File,
    want: &UploadReservation,
    resume: Option<&str>,
) -> u8 {
    let _ = writeln!(
        flow.err,
        "artifact {} ({} bytes): {} {} {} ({})",
        want.expected_digest,
        want.total_size,
        want.artifact_kind.as_str(),
        want.release.package_id,
        want.release.version,
        want.release.release_id
    );
    match flow.go(f, want, resume) {
        Ok(code) | Err(code) => code,
    }
}
