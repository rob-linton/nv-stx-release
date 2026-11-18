//! `plugins import-dir <dir>` (WP-D3-29 task 3, card-direct half; SEAM-23 §3.16 offline bundles, SEAM-19 §3.14), and
//! `console packages import-dir <dir>` (WP-D3-26 task 2): the same run over the console's upload contract
//! ([`run_over`]).
//!
//! - **The bundle** is one directory holding the profile (the one `.nvx` whose manifest `artifact_kind` is
//!   `profile`), one `.nvx` for each of the profile's pins (its manifest `dependencies[]`, each matched by digest, name
//!   and kind) and one `*.dsse.json` trust timestamp envelope. Nothing else is accepted.
//! - **Preflight before any connection** ([`scan`]): a symlink, a directory, a special file, a non-UTF-8 name, a stray
//!   file, zero or two profiles, a pin without its file or with another digest, an unpinned `.nvx`, two files with one
//!   digest, an unreadable artifact or a malformed envelope is refused with exit 2, naming the file.
//! - **The trust envelope is shape-checked, then skipped**: import-dir never changes the trust policy, and the CLI
//!   never builds a policy from the envelope. The envelope is applied together with the policy it signs, through
//!   `trust update --timestamp` on a card or `console trust set --timestamp` on a console (`X-Nv-Stx-Trust-Timestamp`).
//!   The summary says `applied: false` and why; the card still verifies every artifact under the policy in force.
//! - **Order:** the pins in `dependencies[]` order, then the profile, each through `plugins upload`'s flow on the
//!   file handle the preflight opened. The first failure stops the run.
//! - **Output:** each upload's progress on stderr as `plugins upload` prints it; one JSON summary on stdout.
//! - **Exit:** 0 only when every artifact is verified; after a failure, 15 (`effect = partial`) when an artifact was
//!   already staged, else the failed upload's own exit. Nothing is installed or activated.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use nv_stx_errors::map::cli::exit_code;
use nv_stx_errors::{Effect, ErrorKind};
use nv_stx_identity::tls::mgmt::MgmtPin;
use nv_stx_mgmt_api::package::{UploadClient, UploadReservation, UploadSession, UploadState};
use nv_stx_types::{ArtifactDigest, ArtifactKind};
use serde_json::{Value, json};

use super::{EXIT_INTERNAL, EXIT_USAGE, Remote, upload};

/// The artifact file suffix.
const NVX: &str = ".nvx";
/// The trust timestamp envelope's file suffix.
const DSSE: &str = ".dsse.json";
/// The trust timestamp envelope's `payloadType` (SEAM-19 §3.15).
pub(crate) const TRUST_TIMESTAMP_TYPE: &str = "application/vnd.nv-stx.trust-timestamp.v1+json";
/// The largest trust envelope read.
const MAX_ENVELOPE: u64 = 1 << 20;
/// Why the envelope is not sent (the summary's `trust.reason`).
pub(crate) const TRUST_REASON: &str = "import-dir does not change the trust policy; apply the envelope with the policy it signs: `trust update --timestamp` on a card, `console trust set --timestamp` on a console";

/// One `.nvx` of the bundle, opened by the preflight.
struct Member {
    /// The file name inside the directory.
    file: String,
    /// The handle every byte is read from.
    handle: File,
    /// The reservation the manifest names.
    want: UploadReservation,
}

/// A bundle the preflight accepted.
pub(crate) struct Bundle {
    /// The directory as given.
    dir: PathBuf,
    /// The pinned artifacts in the profile's `dependencies[]` order, then the profile.
    order: Vec<Member>,
    /// The trust timestamp envelope's file name.
    trust: String,
}

/// One pin of the profile.
struct Pin {
    name: String,
    kind: ArtifactKind,
    digest: ArtifactDigest,
}

/// The profile's pins, its manifest `dependencies[]` (SEAM-19 §3.14).
fn pins(file: &str, m: &Value) -> Result<Vec<Pin>, String> {
    let deps = m
        .get("dependencies")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            format!("{file}: the profile's manifest.json has no `dependencies` array")
        })?;
    let mut out = Vec::new();
    for (i, d) in deps.iter().enumerate() {
        let text = |k: &str| d.get(k).and_then(Value::as_str);
        let (Some(name), Some(kind), Some(digest)) = (
            text("name"),
            text("artifact_kind").and_then(|k| k.parse::<ArtifactKind>().ok()),
            text("artifact_digest").and_then(|k| k.parse::<ArtifactDigest>().ok()),
        ) else {
            return Err(format!(
                "{file}: dependencies[{i}] is not {{name, artifact_kind, artifact_digest}}"
            ));
        };
        if out.iter().any(|p: &Pin| p.digest == digest) {
            return Err(format!("{file}: dependencies[{i}] pins {digest} twice"));
        }
        out.push(Pin {
            name: name.to_owned(),
            kind,
            digest,
        });
    }
    Ok(out)
}

/// The trust envelope `path` (`shown` in messages), checked for its shape only: a JSON object with exactly
/// `payloadType`, `payload` and `signatures`, of the trust timestamp type. The card is its verifier.
fn envelope(path: &Path, shown: &str) -> Result<(), String> {
    let mut text = Vec::new();
    File::open(path)
        .and_then(|f| f.take(MAX_ENVELOPE + 1).read_to_end(&mut text))
        .map_err(|e| format!("cannot read {shown}: {e}"))?;
    if u64::try_from(text.len()).unwrap_or(u64::MAX) > MAX_ENVELOPE {
        return Err(format!("{shown}: more than {MAX_ENVELOPE} bytes"));
    }
    let v: Value =
        serde_json::from_slice(&text).map_err(|_| format!("{shown} is not a JSON document"))?;
    let keys: Option<BTreeSet<&str>> = v
        .as_object()
        .map(|o| o.keys().map(String::as_str).collect());
    if keys != Some(BTreeSet::from(["payloadType", "payload", "signatures"]))
        || !v.get("payload").is_some_and(Value::is_string)
        || !v.get("signatures").is_some_and(Value::is_array)
    {
        return Err(format!(
            "{shown} is not a DSSE envelope {{payloadType, payload, signatures}}"
        ));
    }
    if v.get("payloadType").and_then(Value::as_str) != Some(TRUST_TIMESTAMP_TYPE) {
        return Err(format!(
            "{shown}: payloadType is not {TRUST_TIMESTAMP_TYPE}"
        ));
    }
    Ok(())
}

/// The preflight: every check on `dir` and its files, before any connection.
///
/// `dir` is first rebuilt from its components, which strips every trailing `/` (a bare `/` stays `/`), collapses
/// repeated separators and drops a non-leading `.`. `lstat("link/")` and `lstat("link/.")` follow the link, so
/// without this a symlinked `<dir>` given as `link/` would pass the symlink refusal (review HIGH).
///
/// # Errors
/// A message naming the refused file.
pub(crate) fn scan(dir: &Path) -> Result<Bundle, String> {
    // ruling I2: the symlink refusal below must see the operand's last component itself, never what it points to
    let dir: PathBuf = dir.components().collect();
    let dir = dir.as_path();
    let shown = dir.display();
    let meta = std::fs::symlink_metadata(dir).map_err(|e| format!("cannot read {shown}: {e}"))?;
    if meta.file_type().is_symlink() {
        return Err(format!("{shown} is a symlink, not a directory"));
    }
    if !meta.is_dir() {
        return Err(format!("{shown} is not a directory"));
    }
    let mut names = Vec::new();
    for e in std::fs::read_dir(dir).map_err(|e| format!("cannot read {shown}: {e}"))? {
        let e = e.map_err(|e| format!("cannot read {shown}: {e}"))?;
        let name = e.file_name();
        let Some(name) = name.to_str() else {
            return Err(format!(
                "{shown}/{}: the name is not UTF-8",
                name.to_string_lossy()
            ));
        };
        names.push(name.to_owned());
    }
    names.sort();
    let (mut nvx, mut trust) = (Vec::new(), Vec::new());
    for name in names {
        let path = dir.join(&name);
        let m = std::fs::symlink_metadata(&path)
            .map_err(|e| format!("cannot read {shown}/{name}: {e}"))?;
        if m.file_type().is_symlink() {
            return Err(format!("{shown}/{name} is a symlink"));
        }
        if m.is_dir() {
            return Err(format!("{shown}/{name} is a directory"));
        }
        if !m.is_file() {
            return Err(format!("{shown}/{name} is not a regular file"));
        }
        let stem = |suffix: &str| name.strip_suffix(suffix).is_some_and(|s| !s.is_empty());
        if name.starts_with('.') {
            return Err(format!("{shown}/{name}: a stray file (dotfile)"));
        } else if stem(DSSE) {
            trust.push(name);
        } else if stem(NVX) {
            nvx.push((name, m));
        } else {
            return Err(format!(
                "{shown}/{name}: a stray file (only *{NVX} and one *{DSSE})"
            ));
        }
    }
    let trust = match trust.as_slice() {
        [one] => one.clone(),
        [] => {
            return Err(format!("{shown}: no trust timestamp envelope (*{DSSE})"));
        }
        many => {
            return Err(format!(
                "{shown}: {} trust envelopes ({}); a bundle holds one",
                many.len(),
                many.join(", ")
            ));
        }
    };
    envelope(&dir.join(&trust), &format!("{shown}/{trust}"))?;
    let mut members: Vec<(Member, Value)> = Vec::new();
    for (name, scanned) in nvx {
        let (handle, want, manifest) = upload::read_manifest(&dir.join(&name))?;
        let opened = handle
            .metadata()
            .map_err(|e| format!("cannot read {shown}/{name}: {e}"))?;
        // the handle must be the very file the scan saw, so a file swapped in after the scan is refused
        if (opened.dev(), opened.ino()) != (scanned.dev(), scanned.ino()) {
            return Err(format!("{shown}/{name} changed during the preflight"));
        }
        if let Some((other, _)) = members
            .iter()
            .find(|(o, _)| o.want.expected_digest == want.expected_digest)
        {
            return Err(format!(
                "{shown}/{name} and {shown}/{} have one digest, {}",
                other.file, want.expected_digest
            ));
        }
        members.push((
            Member {
                file: name,
                handle,
                want,
            },
            manifest,
        ));
    }
    let profiles: Vec<usize> = members
        .iter()
        .enumerate()
        .filter(|(_, (m, _))| m.want.artifact_kind == ArtifactKind::Profile)
        .map(|(i, _)| i)
        .collect();
    let at = match profiles.as_slice() {
        [one] => *one,
        [] => return Err(format!("{shown}: no profile (an *{NVX} of kind profile)")),
        many => {
            let files: Vec<String> = many
                .iter()
                .filter_map(|&i| members.get(i).map(|(m, _)| format!("{shown}/{}", m.file)))
                .collect();
            return Err(format!(
                "{} profiles ({}); a bundle holds one",
                files.len(),
                files.join(", ")
            ));
        }
    };
    let (profile, manifest) = members.remove(at);
    let pins = pins(&format!("{shown}/{}", profile.file), &manifest)?;
    let mut rest: Vec<Member> = members.into_iter().map(|(m, _)| m).collect();
    let mut order = Vec::new();
    for p in &pins {
        let label = format!("{} ({}) {}", p.name, p.kind.as_str(), p.digest);
        match rest.iter().position(|m| m.want.expected_digest == p.digest) {
            Some(i) => {
                let m = rest.remove(i);
                if m.want.release.package_id != p.name || m.want.artifact_kind != p.kind {
                    return Err(format!(
                        "{shown}/{}: has the digest the profile pins for {label}, but is {} ({})",
                        m.file,
                        m.want.release.package_id,
                        m.want.artifact_kind.as_str()
                    ));
                }
                order.push(m);
            }
            None => {
                return Err(
                    match rest.iter().find(|m| {
                        m.want.release.package_id == p.name && m.want.artifact_kind == p.kind
                    }) {
                        Some(m) => format!(
                            "{shown}/{}: digest {}, but the profile pins {label}",
                            m.file, m.want.expected_digest
                        ),
                        None => format!("{shown}: the profile pins {label}, and no file has it"),
                    },
                );
            }
        }
    }
    if let Some(m) = rest.first() {
        return Err(format!(
            "{shown}/{}: {} is not pinned by the profile {}",
            m.file, m.want.expected_digest, profile.file
        ));
    }
    order.push(profile);
    Ok(Bundle {
        dir: dir.to_owned(),
        order,
        trust,
    })
}

/// What one upload's stdout tells the summary: its upload ID when the last body was a session, and the problem (the
/// problem document, or the failed session's `failure`) when it was not verified.
fn outcome(buf: &[u8], entry: &mut serde_json::Map<String, Value>, verified: bool) {
    let Ok(v) = serde_json::from_slice::<Value>(buf.trim_ascii()) else {
        return;
    };
    match serde_json::from_value::<UploadSession>(v.clone()) {
        Ok(s) => {
            entry.insert("upload_id".to_owned(), json!(s.upload_id));
            if !verified && s.state == UploadState::Failed {
                entry.insert("problem".to_owned(), json!(s.failure));
            }
        }
        Err(_) if !verified => {
            entry.insert("problem".to_owned(), v);
        }
        Err(_) => {}
    }
}

/// Runs `plugins import-dir <dir>` against the node `r`.
pub(super) fn run(
    r: &Remote,
    pin: MgmtPin,
    client: &UploadClient<'_>,
    dir: &Path,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    run_over(&upload::NodeLink { r, pin }, client, dir, out, err)
}

/// Stages the bundle `dir` over `link`: a node's management API (`plugins import-dir`) or the console's (`console
/// packages import-dir`, WP-D3-26 task 2), which serve the same SEAM-17 §3.14.2 upload contract.
pub(crate) fn run_over(
    link: &dyn upload::Link,
    client: &UploadClient<'_>,
    dir: &Path,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let bundle = match scan(dir) {
        Ok(b) => b,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return EXIT_USAGE;
        }
    };
    let Some(profile) = bundle.order.last() else {
        return EXIT_INTERNAL;
    };
    let _ = writeln!(
        err,
        "import-dir {}: profile {} ({}), {} pinned artifact(s)",
        bundle.dir.display(),
        profile.file,
        profile.want.expected_digest,
        bundle.order.len().saturating_sub(1)
    );
    // the trust slot, before any artifact is staged, sends nothing: no upload route takes the envelope (SEAM-17
    // §3.12), and the CLI never builds a policy from it
    let _ = writeln!(err, "trust {}: not applied: {TRUST_REASON}", bundle.trust);
    let mut artifacts = Vec::new();
    let (mut staged, mut code) = (0usize, 0u8);
    for m in &bundle.order {
        let mut entry = serde_json::Map::new();
        entry.insert("file".to_owned(), json!(m.file));
        entry.insert(
            "digest".to_owned(),
            json!(m.want.expected_digest.to_string()),
        );
        entry.insert(
            "artifact_kind".to_owned(),
            json!(m.want.artifact_kind.as_str()),
        );
        entry.insert("name".to_owned(), json!(m.want.release.package_id));
        if code != 0 {
            entry.insert("state".to_owned(), json!("not_attempted"));
            artifacts.push(Value::Object(entry));
            continue;
        }
        let mut buf = Vec::new();
        // SEAM-20 INV-ERR-14: the reserve key is the artifact's digest, so a rerun replays a verified session and
        // resumes an open one instead of opening a second
        let own = upload::run_open_over(link, client, &m.handle, &m.want, &mut buf, err);
        outcome(&buf, &mut entry, own == 0);
        if own == 0 {
            staged = staged.saturating_add(1);
            entry.insert("state".to_owned(), json!("staged"));
        } else {
            entry.insert("state".to_owned(), json!("failed"));
            entry.insert("exit".to_owned(), json!(own));
            // SEAM-20 INV-ERR-27: after a staged artifact a failure is partial, never all-or-nothing
            code = if staged > 0 {
                exit_code(ErrorKind::Internal, Effect::Partial).unwrap_or(EXIT_INTERNAL)
            } else {
                own
            };
        }
        artifacts.push(Value::Object(entry));
    }
    // SEAM-19 INV-DEP-07: an offline bundle is never auto-installed; no installation route is called
    let summary = json!({
        "directory": bundle.dir.display().to_string(),
        "profile": {"file": profile.file, "digest": profile.want.expected_digest.to_string()},
        "artifacts": artifacts,
        "trust": {"file": bundle.trust, "applied": false, "reason": TRUST_REASON},
        "installed": 0,
    });
    let _ = writeln!(out, "{summary}");
    if code == 0 {
        // SEAM-23 INV-CON-22: staged, never installed
        let _ = writeln!(
            err,
            "import-dir {}: {staged} artifact(s) staged, none installed",
            bundle.dir.display()
        );
    }
    code
}
