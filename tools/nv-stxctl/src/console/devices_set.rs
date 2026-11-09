//! `nv-stxctl console devices set` (WP-D1-14; per SEAM-23 §3.23 and §11 `S/registered-devices/{device_id}` `PATCH`,
//! `console:devices.admin`): changes a registered card's labels, groups and delegated actions under `If-Match`.
//!
//! `console devices set <node_id> --if-match <rev> [--label key=value]... [--no-labels] [--group gp_…]...
//! [--no-groups] [--actions a,b,…]` sends `PATCH /v1/system/registered-devices/{node_id}` with `If-Match: "r<rev>"`
//! and a JSON body holding only the members given.
//!
//! **Every member given REPLACES the stored set whole; none is merged** (the console's `DevicePatch`, "each field
//! present replaces that set whole", and `patch_device`, which keeps a stored set only when its member is absent). So:
//!
//! - `--label key=value`, repeated, is the card's whole new label set: a label not named is removed. `--no-labels`
//!   sends `labels: {}`, which clears them. The two never go together. Omitting both keeps the labels.
//! - `--group gp_…`, repeated, is the card's whole new group list (every group must already exist on the console).
//!   `--no-groups` sends `groups: []`. The two never go together. Omitting both keeps the groups.
//! - `--actions a,b,…` is the whole new delegated set (`delegated_actions`). A set that only narrows the current one
//!   may wait for the card; a widening needs the card's live session (`CON_CHANNEL_DISCONNECTED` without one). The
//!   card applies the set intersected with its own local ceiling, so the effective set it reports may be smaller.
//!
//! Checked before any connection (exit 2, nothing sent): `node_id` is a node ID (`nd_…`, the `devices show` rule), so
//! it cannot reshape the path; `--if-match` is required and is the view's `revision` (`3` or `r3`); a label key is
//! 1-63 of `[a-z0-9._/-]` and a value 0-63 of `[A-Za-z0-9._-]` (the console's `label_key_ok` and `label_value_ok`), at
//! most 32 labels and no key twice; a group is a device group ID (`gp_…`), at most 32 and none twice; `--actions` is
//! 1-8 of the eight action-group names, none twice; at least one of the change flags is given.
//!
//! Answers: 200 prints the view at the next revision, exit 0; 202 prints the view and says on stderr that the
//! delegation change is still pending at the card, exit 17 (`EXIT_ACCEPTED`: per SEAM-20 §3.26 "a `202` is not
//! completion", INV-ERR-26, as `plugins upload` does for an accepted completion); a refusal exits by its problem
//! (428 `ERR_PRECONDITION_REQUIRED`, 412 `ERR_REVISION_CONFLICT`, `AUZ_DENIED`, `CON_*`). The request is sent exactly
//! once: a refusal is never retried, never re-sent without `If-Match` and never re-sent at a re-read revision. A lost
//! answer is `outcome_unknown` (exit 12), since the change may have been made.

use std::collections::BTreeMap;
use std::io::Write;

use nv_stx_errors::map::cli::EXIT_ACCEPTED;
use nv_stx_types::id::{DeviceGroupId, NodeId};

use super::groups::{head, revision};
use super::{ConsoleRemote, DEFAULT_ACTIONS, REGISTERED_DEVICES_PATH, answer, failed, send};
use crate::remote::EXIT_USAGE;

/// The console's selector limit (per SEAM-23 §3.15.1: at most 32 labels and 32 groups).
const MAX_SELECTORS: usize = 32;

/// The action group the default sets never hold (per SEAM-23 OD-CON-14), the eighth name.
const TRANSFER: &str = "transfer";

/// `console devices set <node_id> …`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SetCommand {
    /// The card's node ID.
    pub(crate) node_id: String,
    /// The view's `revision` the change is made against.
    pub(crate) revision: u64,
    /// The new label set, replacing the stored one; `Some(empty)` clears it.
    pub(crate) labels: Option<BTreeMap<String, String>>,
    /// The new group list, replacing the stored one; `Some(empty)` clears it.
    pub(crate) groups: Option<Vec<String>>,
    /// The new delegated set, replacing the stored one.
    pub(crate) actions: Option<Vec<String>>,
}

/// The `set` flags that take no value.
pub(crate) const SWITCHES: [&str; 2] = ["--no-labels", "--no-groups"];
/// The `set` flags that repeat.
pub(crate) const REPEATED: [&str; 2] = ["--label", "--group"];

/// A label key: 1-63 bytes of `[a-z0-9._/-]` (the console's `label_key_ok`).
fn label_key_ok(k: &str) -> bool {
    (1..=63).contains(&k.len())
        && k.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'/' | b'-')
        })
}

/// A label value: 0-63 bytes of `[A-Za-z0-9._-]` (the console's `label_value_ok`).
fn label_value_ok(v: &str) -> bool {
    v.len() <= 63
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// `--actions a,b,…`: 1-8 of the eight action-group names, none twice.
fn action_set(s: &str) -> Result<Vec<String>, String> {
    let mut seen = Vec::new();
    for a in s.split(',') {
        if !DEFAULT_ACTIONS.contains(&a) && a != TRANSFER {
            return Err(format!(
                "--actions names action groups: {},{TRANSFER}",
                DEFAULT_ACTIONS.join(",")
            ));
        }
        if seen.iter().any(|x: &String| x == a) {
            return Err(format!("--actions names {a} twice"));
        }
        seen.push(a.to_owned());
    }
    Ok(seen)
}

/// Parses `set <node_id>` with its flags: `if_match` and `actions` as given once, `flags` the [`REPEATED`] and
/// [`SWITCHES`] flags in argv order (a switch with `None`).
///
/// # Errors
/// A usage message.
pub(crate) fn parse(
    node_id: &str,
    if_match: Option<&str>,
    actions: Option<&str>,
    flags: &[(&str, Option<&str>)],
) -> Result<SetCommand, String> {
    NodeId::parse_text(node_id).map_err(|_| format!("{node_id} is not a node ID (nd_…)"))?;
    let rev = if_match.ok_or("devices set needs --if-match <revision> (the view's `revision`)")?;
    let revision = revision(Some(rev))
        .map_err(|_| "--if-match is the device's revision (a number, or r<number>)".to_owned())?;
    let (mut labels, mut groups) = (BTreeMap::new(), Vec::new());
    let (mut label_given, mut no_labels, mut group_given, mut no_groups) =
        (false, false, false, false);
    for &(flag, value) in flags {
        match (flag, value) {
            ("--label", Some(kv)) => {
                label_given = true;
                let (k, v) = kv
                    .split_once('=')
                    .ok_or_else(|| "--label is key=value".to_owned())?;
                if !label_key_ok(k) || !label_value_ok(v) {
                    return Err(
                        "a label key is 1-63 of [a-z0-9._/-] and a value 0-63 of [A-Za-z0-9._-]"
                            .to_owned(),
                    );
                }
                if labels.insert(k.to_owned(), v.to_owned()).is_some() {
                    return Err(format!("--label {k} given twice"));
                }
            }
            ("--group", Some(g)) => {
                group_given = true;
                DeviceGroupId::parse_text(g)
                    .map_err(|_| format!("{g} is not a device group ID (gp_…)"))?;
                if groups.iter().any(|x| x == g) {
                    return Err(format!("--group {g} given twice"));
                }
                groups.push(g.to_owned());
            }
            ("--no-labels", None) => no_labels = true,
            ("--no-groups", None) => no_groups = true,
            _ => return Err(format!("{flag} is not a `devices set` flag")),
        }
    }
    if label_given && no_labels {
        return Err("--label and --no-labels never go together".to_owned());
    }
    if group_given && no_groups {
        return Err("--group and --no-groups never go together".to_owned());
    }
    if labels.len() > MAX_SELECTORS || groups.len() > MAX_SELECTORS {
        return Err(format!(
            "at most {MAX_SELECTORS} labels and {MAX_SELECTORS} groups"
        ));
    }
    let actions = actions.map(action_set).transpose()?;
    if !(label_given || no_labels || group_given || no_groups || actions.is_some()) {
        return Err(
            "devices set needs at least one of --label, --no-labels, --group, --no-groups and --actions"
                .to_owned(),
        );
    }
    Ok(SetCommand {
        node_id: node_id.to_owned(),
        revision,
        labels: (label_given || no_labels).then_some(labels),
        groups: (group_given || no_groups).then_some(groups),
        actions,
    })
}

/// The PATCH body: only the members given.
fn body(s: &SetCommand) -> String {
    let mut m = serde_json::Map::new();
    if let Some(l) = &s.labels {
        m.insert("labels".to_owned(), serde_json::json!(l));
    }
    if let Some(g) = &s.groups {
        m.insert("groups".to_owned(), serde_json::json!(g));
    }
    if let Some(a) = &s.actions {
        m.insert("delegated_actions".to_owned(), serde_json::json!(a));
    }
    serde_json::Value::Object(m).to_string()
}

/// Runs `s` against the console of `c` (`host` its `host:port`): one request, never retried.
pub(crate) fn run(
    c: &ConsoleRemote,
    s: &SetCommand,
    host: &str,
    token: Option<&str>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let path = format!("{REGISTERED_DEVICES_PATH}/{}", s.node_id);
    let payload = body(s);
    let Some(h) = head(
        "PATCH",
        &path,
        host,
        token,
        Some(s.revision),
        Some(payload.len()),
    ) else {
        let _ = writeln!(err, "nv-stxctl: {host}: not a valid request");
        return EXIT_USAGE;
    };
    // one request, whatever it answers: never a retry, a re-read or a send without If-Match
    match send(c, &[h.as_bytes(), payload.as_bytes()]) {
        Ok((status, b)) => {
            let code = answer(c, host, status, &b, out, err);
            if status != 202 || code != 0 {
                return code;
            }
            let _ = writeln!(
                err,
                "the delegated_actions change is pending at the card (see pending_delegation); \
                 `console devices show {}` reports when it applies",
                s.node_id
            );
            // an accepted change is never reported as completed (per SEAM-20 INV-ERR-26)
            EXIT_ACCEPTED
        }
        // a PATCH whose answer was lost may have changed the console
        Err(f) => failed(host, &f, true, err),
    }
}
