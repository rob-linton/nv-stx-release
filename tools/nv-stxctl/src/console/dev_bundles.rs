//! `nv-stxctl console dev bundles …` (WP-D1-04 with WP-D1-14's console authority): the reproduction-bundle records of
//! a PDK development session (`/dev/v1/sessions/{ds}/bundles`, per SEAM-17 §3.18.5-§3.18.6 `D/bundles` and SEAM-23
//! §3.20.1), through the console client of [`super`].
//!
//! - `console dev bundles create <ds> --bundle-label <l> [--bundle-card nd_…]… [--bundle-artifact sha256:…]…`:
//!   `POST /dev/v1/sessions/{ds}/bundles` `{label, cards, artifact_digests}`. `cards` is sent only when a
//!   `--bundle-card` is given (the console then defaults to every card of the session); `artifact_digests` is always
//!   sent, empty when no `--bundle-artifact` is given. A 201 prints the new bundle. In a session not yet started it
//!   stays `requested` and no card is asked; in an active session the console asks each bundle card for its
//!   `dev.bundles.capture` (a read: nothing on the card changes) and the 201 is the `captured` bundle with its
//!   `nv-stx.repro-bundle.v1` `document` and `bundle_digest`. When a card does not contribute, the bundle is recorded
//!   `failed` with that `detail_code` and the create answers the code instead (see below).
//! - `console dev bundles list <ds>`: `GET /dev/v1/sessions/{ds}/bundles`, the session's bundles.
//! - `console dev bundles show <ds> <seq>`: `GET /dev/v1/sessions/{ds}/bundles/{seq}`.
//! - `console dev bundles export <ds> <seq>` (S2.13 EX-D1-15): `POST /dev/v1/sessions/{ds}/bundles/{seq}/export` with
//!   no body. A 200 prints the captured `nv-stx.repro-bundle.v1` document as the console's exact JCS bytes (with
//!   `--output json`, nothing added, so its SHA-256 is the bundle's `bundle_digest`). The console answers it only after
//!   its canary scan: a secret-shaped string is `MGT_FIELD_INVALID` (2) and nothing is printed but the problem; a
//!   bundle that is not `captured` is `ERR_FAILED_PREREQUISITE`. The export writes nothing anywhere, here or on the
//!   console, and a lost answer is a read (13).
//! - `console dev bundles restore <ds> <seq>` (S2.19 plan slice 7): `POST /dev/v1/sessions/{ds}/bundles/{seq}/restore`
//!   with no body. The row is planned (`x-nv-stx-stage: DEV-1`; the bundle documents say `restore:
//!   "unsupported_feature"`), so the console answers its owner `unsupported_feature` (501, exit 9). A lost answer is
//!   `outcome_unknown` (12): the row's effect is not frozen.
//!
//! Every argument is checked to the console's own rules (`nv-stx-console` `api/dev.rs` `create_bundle`) before any
//! connection (exit 2, nothing sent): `ds` is a `ds_…` ID, so it cannot reshape the path; the label is the console's
//! `valid_action` (1-64 bytes of `[a-z0-9._-]`); each card is a node ID in its one canonical text form, none given
//! twice (the console refuses a repeated card) and at most 16; each artifact
//! is the one canonical `ArtifactDigest` text form, `sha256:` and 64 lowercase hex (its `FromStr`), none given twice
//! and at most 256; the whole body fits the console's 16 KiB request bound (which about 220 digests fill, so it binds
//! before the 256); a `seq` is in the console's own `seq` text form (1-10 digits, no leading zero, at most
//! `u32::MAX`), so `show` cannot reshape the path either. The three options take a value each, are unique to this
//! verb (`--label` is `console devices list`'s) and belong to `create` only.
//!
//! What the console answers (exits per SEAM-20 §3.26 through `problem_exit`): only a `pdk` console serves `/dev/v1`,
//! and any other answers the concealed 404 (5); a session that is not the caller's (the router's owner rule), or
//! none, is the concealed 404 (5) on every verb, and so is an expired or stopped one, or an artifact digest the
//! session has not recorded, on `create`, and a `seq` naming no bundle on `show`; a session whose
//! `permitted_operations` lacks `bundles` refuses `create` with `CON_ACTION_NOT_DELEGATED` (4); a card the session
//! did not pin is `CON_TARGET_MISMATCH` (4); the session's 64-bundle cap is `ERR_LIMIT_EXCEEDED` (2). In an active
//! session a card's refusal is answered with the card's code unchanged (for example `CON_ACTION_NOT_DELEGATED`, 4),
//! a card with no live channel is `CON_CHANNEL_DISCONNECTED`, an unanswered card `CON_REQUEST_EXPIRED`, a document over
//! the console's 48 KiB bound `ERR_LIMIT_EXCEEDED` (2), each with the bundle recorded `failed`; `show` then reads it.
//! A lost answer
//! to `create` is `outcome_unknown` (12), with a stderr line saying the bundle may have been recorded; a lost `list`
//! or `show` is a read (13).

use std::io::Write;

use nv_stx_mgmt_api::health::get_request;
use nv_stx_types::ArtifactDigest;
use nv_stx_types::id::{DevSessionId, NodeId};

use super::{ConsoleRemote, USER_AGENT, answer, failed, head_for, send};
use crate::remote::EXIT_USAGE;

/// The session collection (`D/sessions`, per SEAM-17 §3.18.5).
const DEV_SESSIONS_PATH: &str = "/dev/v1/sessions";
/// The `D/bundles` suffix.
const BUNDLES_SUFFIX: &str = "/bundles";
/// The `D/bundles/{seq}/export` suffix.
const EXPORT_SUFFIX: &str = "/export";
/// The `D/bundles/{seq}/restore` suffix (planned).
const RESTORE_SUFFIX: &str = "/restore";
/// The console's bounds (`nv-stx-console` `api/dev.rs` `create_bundle`): the label, cards and artifacts per bundle.
const MAX_LABEL_LEN: usize = 64;
const MAX_CARDS: usize = 16;
const MAX_ARTIFACTS: usize = 256;
/// The console's request-body bound (`nv-stx-console` `api.rs` `MAX_BODY_BYTES`; a larger body is its 413
/// `ERR_LIMIT_EXCEEDED`). It binds before [`MAX_ARTIFACTS`]: about 220 digests fill it.
const MAX_BODY_BYTES: usize = 16 * 1024;

/// The options of `create`; each takes a value, as `profile::parse`'s option scan assumes.
pub(crate) const FLAGS: [&str; 3] = ["--bundle-label", "--bundle-card", "--bundle-artifact"];

pub(super) const USAGE: &str = "console dev bundles serves `create <ds> --bundle-label <l> [--bundle-card nd_…]… \
                     [--bundle-artifact sha256:…]…`, `list <ds>`, `show <ds> <seq>`, `export <ds> <seq>` and `restore <ds> <seq>`";

/// A `console dev bundles` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DevBundlesCommand {
    /// `create <ds> …`.
    Create(Create),
    /// `list <ds>`.
    List(String),
    /// `show <ds> <seq>`.
    Show(String, u32),
    /// `export <ds> <seq>`.
    Export(String, u32),
    /// `restore <ds> <seq>` (planned).
    Restore(String, u32),
}

/// A checked `create` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Create {
    /// The session, canonical `ds_…`.
    ds: String,
    /// The label.
    label: String,
    /// The cards, canonical `nd_…`, in the order given; `None` leaves the console's default (every card of the session).
    cards: Option<Vec<String>>,
    /// The artifact digests, canonical, in the order given.
    artifact_digests: Vec<String>,
}

/// The console's `valid_action` (its rule for the label): 1-64 bytes of `[a-z0-9._-]`.
fn valid_label(a: &str) -> bool {
    (1..=MAX_LABEL_LEN).contains(&a.len())
        && a.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// A bundle's sequence number in the console's `seq` text form: 1-10 digits without a leading zero, at most `u32::MAX`.
fn bundle_seq(s: &str) -> Option<u32> {
    (!s.is_empty() && s.len() <= 10 && s.bytes().all(|b| b.is_ascii_digit()) && !s.starts_with('0'))
        .then(|| s.parse().ok())
        .flatten()
}

fn session_id(s: &str) -> Result<String, String> {
    DevSessionId::parse_text(s)
        .map(|d| d.to_text())
        .map_err(|_| format!("{s} is not a development session ID (ds_…)"))
}

fn create(ds: &str, flags: &[(&str, &str)]) -> Result<Create, String> {
    let (mut label, mut cards, mut digests) = (None, Vec::new(), Vec::new());
    for &(f, v) in flags {
        match f {
            "--bundle-label" => {
                if label.replace(v).is_some() {
                    return Err(format!("{f} given twice"));
                }
            }
            "--bundle-card" => {
                let n = NodeId::parse_text(v)
                    .map_err(|_| format!("--bundle-card {v} is not a node ID (nd_…)"))?
                    .to_text();
                // the console refuses a repeated card as a malformed request
                if cards.contains(&n) {
                    return Err(format!("--bundle-card {n} given twice"));
                }
                cards.push(n);
            }
            "--bundle-artifact" => {
                let d = v
                    .parse::<ArtifactDigest>()
                    .map(|a| a.to_string())
                    .map_err(|_| {
                        "--bundle-artifact is sha256: and 64 lowercase hex digits".to_owned()
                    })?;
                // the console refuses a repeated digest as a malformed request
                if digests.contains(&d) {
                    return Err(format!("--bundle-artifact {d} given twice"));
                }
                digests.push(d);
            }
            _ => {
                return Err(format!(
                    "{f} does not apply to `console dev bundles create`"
                ));
            }
        }
    }
    let ds = session_id(ds)?;
    let label = label.ok_or("create needs --bundle-label <l>")?;
    if !valid_label(label) {
        return Err(format!(
            "--bundle-label is 1-{MAX_LABEL_LEN} bytes of [a-z0-9._-]"
        ));
    }
    if cards.len() > MAX_CARDS {
        return Err(format!("at most {MAX_CARDS} --bundle-card"));
    }
    if digests.len() > MAX_ARTIFACTS {
        return Err(format!("at most {MAX_ARTIFACTS} --bundle-artifact"));
    }
    let c = Create {
        ds,
        label: label.to_owned(),
        cards: (!cards.is_empty()).then_some(cards),
        artifact_digests: digests,
    };
    let len = body(&c).len();
    if len > MAX_BODY_BYTES {
        return Err(format!(
            "the request body would be {len} bytes and the console takes at most {MAX_BODY_BYTES}: name fewer \
             --bundle-artifact"
        ));
    }
    Ok(c)
}

/// Parses the words after `console dev bundles`, with the create options in the order given.
///
/// # Errors
/// A usage message.
pub(crate) fn parse(words: &[&str], flags: &[(&str, &str)]) -> Result<DevBundlesCommand, String> {
    if let (Some((f, _)), false) = (flags.first(), matches!(words, ["create", _])) {
        return Err(format!("{f} belongs to `console dev bundles create` only"));
    }
    Ok(match words {
        ["create", ds] => DevBundlesCommand::Create(create(ds, flags)?),
        ["list", ds] => DevBundlesCommand::List(session_id(ds)?),
        ["show", ds, n] => DevBundlesCommand::Show(
            session_id(ds)?,
            bundle_seq(n).ok_or_else(|| {
                format!("{n} is not a bundle's sequence number (1 to {})", u32::MAX)
            })?,
        ),
        ["export", ds, n] => DevBundlesCommand::Export(
            session_id(ds)?,
            bundle_seq(n).ok_or_else(|| {
                format!("{n} is not a bundle's sequence number (1 to {})", u32::MAX)
            })?,
        ),
        ["restore", ds, n] => DevBundlesCommand::Restore(
            session_id(ds)?,
            bundle_seq(n).ok_or_else(|| {
                format!("{n} is not a bundle's sequence number (1 to {})", u32::MAX)
            })?,
        ),
        _ => return Err(USAGE.to_owned()),
    })
}

/// The `create` body: `label`, `cards` only when given, and `artifact_digests`.
fn body(c: &Create) -> String {
    let mut m = serde_json::Map::new();
    m.insert("label".to_owned(), c.label.clone().into());
    if let Some(cards) = &c.cards {
        m.insert("cards".to_owned(), cards.clone().into());
    }
    m.insert(
        "artifact_digests".to_owned(),
        c.artifact_digests.clone().into(),
    );
    serde_json::Value::Object(m).to_string()
}

/// Runs `d` against the console of `c` (`host` its `host:port`).
pub(crate) fn run(
    c: &ConsoleRemote,
    d: &DevBundlesCommand,
    host: &str,
    token: Option<&str>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let (path, payload) = match d {
        DevBundlesCommand::List(ds) => (format!("{DEV_SESSIONS_PATH}/{ds}{BUNDLES_SUFFIX}"), None),
        DevBundlesCommand::Show(ds, n) => (
            format!("{DEV_SESSIONS_PATH}/{ds}{BUNDLES_SUFFIX}/{n}"),
            None,
        ),
        DevBundlesCommand::Create(r) => (
            format!("{DEV_SESSIONS_PATH}/{}{BUNDLES_SUFFIX}", r.ds),
            Some(body(r)),
        ),
        DevBundlesCommand::Export(ds, n) => (
            format!("{DEV_SESSIONS_PATH}/{ds}{BUNDLES_SUFFIX}/{n}{EXPORT_SUFFIX}"),
            None,
        ),
        DevBundlesCommand::Restore(ds, n) => (
            format!("{DEV_SESSIONS_PATH}/{ds}{BUNDLES_SUFFIX}/{n}{RESTORE_SUFFIX}"),
            None,
        ),
    };
    let head = match (&payload, d) {
        (Some(b), _) => head_for("POST", &path, host, token, Some(b.len())),
        // the export is a POST with no body; it writes nothing, so it is retried and reported as a read
        (None, DevBundlesCommand::Export(..) | DevBundlesCommand::Restore(..)) => {
            head_for("POST", &path, host, token, Some(0))
        }
        (None, _) => get_request(&path, host, token, USER_AGENT).ok(),
    };
    let Some(head) = head else {
        let _ = writeln!(err, "nv-stxctl: {host}: not a valid request");
        return EXIT_USAGE;
    };
    let parts: Vec<&[u8]> = [Some(head.as_bytes()), payload.as_deref().map(str::as_bytes)]
        .into_iter()
        .flatten()
        .collect();
    // a restore's effect is not frozen (planned), so a lost answer to it is never "nothing done"
    let write = payload.is_some() || matches!(d, DevBundlesCommand::Restore(..));
    match send(c, &parts) {
        Ok((status, b)) => answer(c, host, status, &b, out, err),
        Err(f) => {
            // a lost answer to a write is never "nothing done" (per SEAM-20 INV-ERR-14)
            if let (true, DevBundlesCommand::Create(r)) = (f.sent, d) {
                let _ = writeln!(
                    err,
                    "nv-stxctl: the console may have recorded the bundle: `console dev bundles list {}` tells; \
                     creating it again records a second bundle",
                    r.ds
                );
            }
            failed(host, &f, write, err)
        }
    }
}
