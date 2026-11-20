//! `nv-stxctl console dev faults …` (S2.13, the PDK console's `D/faults` routes, remote mode with `--authority
//! console`): the faults of a PDK development session (`/dev/v1/sessions/{ds}/faults`, per SEAM-17 §3.18.5 `D/faults`
//! and the §3.18.6 fault fields), through the console client of [`super`].
//!
//! - `console dev faults create <ds> --failpoint <a.b.c> --fault-card <nd_…> --fault-service <svc> [--fault-instance
//!   <inst>] --fault-action <ACTION> --fault-trigger <TRIGGER> --fault-max-hits <1-1000000> --fault-expires
//!   <1-3600000> [--fault-cleanup auto|on_session_stop] [--fault-selector-namespace <ns_…> --fault-selector-bucket
//!   <bk_…> --fault-selector-key-prefix <prefix>]`: `POST /dev/v1/sessions/{ds}/faults` `{failpoint, target: {node_id,
//!   service, instance?}, action, trigger, lifetime: {max_hits, expires_ms}, cleanup?, selector?: {namespace_id,
//!   bucket_id, key_prefix}}`. The console relays it to the card's `dev.faults.arm`; its 201 prints the `armed` fault,
//!   and a card refusal is the card's code.
//! - The selector (S2.13 PR-3, the console's `FaultSelector`): a storage failpoint fires only on writes to the selected
//!   namespace and bucket whose object key starts with the prefix. As the console requires, the three selector options
//!   are given all together and exactly when `--fault-service` is `nv-stx-storage`: a storage fault without them, a
//!   partial selector, or a selector on any other service is a usage error (2) before any connection. The namespace
//!   and bucket are SEAM-02 IDs (`ns_…`, `bk_…`), sent in canonical form; the prefix is 1-1024 bytes, sent as given.
//! - `console dev faults list <ds>`: `GET /dev/v1/sessions/{ds}/faults`, the session's faults (`{items: […]}`).
//! - `console dev faults show <ds> <seq>`: `GET /dev/v1/sessions/{ds}/faults/{seq}`.
//! - `console dev faults remove <ds> <seq>`: `DELETE /dev/v1/sessions/{ds}/faults/{seq}` with no body (the console
//!   refuses a remove that has one). The console relays the card's `dev.faults.disarm`; its 200 prints the `removed`
//!   fault, a repeat answers the same record, and a fault whose arm is still in flight is `ERR_FAILED_PREREQUISITE`.
//!
//! `--fault-action` is one word: `delay:<ms>` (1-60000), `error:<CODE>` (`[A-Z][A-Z0-9_]{0,63}`),
//! `exhaust_budget:<resource>` (1-64 of `[a-z0-9._-]`), `reorder:<window>` (1-1024), or one of `kill_process`,
//! `drop_connection`, `withhold_destination` and `crash`. `--fault-trigger` is one word: `always`, `nth:<n>`
//! (1-1000000), `probability:<p>:<seed>` or `after:<ms>` (1-3600000). Both are sent as the console's externally
//! tagged JSON (`{"delay":{"ms":5}}`, `"crash"`). `p` is the exact decimal string, sent as a JSON string and never as
//! a float: `^(0(\.[0-9]{1,6})?|1(\.0{1,6})?)$` and above 0; `seed` is a canonical decimal `u64`, also sent as a JSON
//! string. `instance` is sent only with `--fault-instance` and `cleanup` only with `--fault-cleanup`, so the console's
//! default (`auto`) applies otherwise.
//!
//! Every argument is checked to the rules the console applies (the card wire type's `nv-stx-console-proto`
//! `envelope.rs` `valid_failpoint`, `valid_service`, `valid_instance`, `valid_error_code`, `valid_probability` and
//! `FAULT_*` bounds; `api/dev.rs` `seq` and `fault_path`)
//! before any connection (exit 2, nothing sent): `ds` is a `ds_…` ID and `seq` the console's `seq` text form (1-10
//! digits, no leading zero, at most `u32::MAX`), so neither can reshape the path; the failpoint is three
//! dot-separated parts of 1-64 `[a-z0-9_]` each starting with a letter, 1-128 bytes in all; the card is an `nd_…` ID,
//! sent in its canonical form as the console compares it; the service is 1-64 of `[a-z0-9._@-]` starting with a
//! letter; the instance 1-64 of `[a-z0-9._-]`; every integer is decimal with no sign and no leading zero, within its
//! range. Each option takes one value that does not start with `-` and appears once; the twelve options belong to
//! `create` only, and `create` refuses every other verb's options.
//!
//! What the console answers (exits per SEAM-20 §3.26 through `problem_exit`): only a `pdk` console serves `/dev/v1`,
//! and any other answers the concealed 404 (5); a session that is not the caller's, or none, is the concealed 404 (5)
//! on every verb, and so is an expired or stopped one on `create` and `remove`, and a `seq` naming no fault on `show`
//! and `remove`; a session whose `permitted_operations` lacks `faults` refuses `create` with
//! `CON_ACTION_NOT_DELEGATED` (4), and a card the session did not pin with `CON_TARGET_MISMATCH` (4); the session's
//! 256-fault cap (with no terminal record to evict) is `ERR_LIMIT_EXCEEDED` (2). A lost answer to `create` or `remove`
//! is `outcome_unknown` (12), with a stderr line saying the fault may have been armed or removed; a lost `list` or
//! `show` is a read (13).

use std::io::Write;

use nv_stx_mgmt_api::health::get_request;
use nv_stx_types::id::{BucketId, DevSessionId, NamespaceId, NodeId};
use serde::Serialize;

use super::{ConsoleRemote, USER_AGENT, answer, failed, head_for, send};
use crate::remote::EXIT_USAGE;

/// The session collection (`D/sessions`, per SEAM-17 §3.18.5).
const DEV_SESSIONS_PATH: &str = "/dev/v1/sessions";
/// The `D/faults` suffix.
const FAULTS_SUFFIX: &str = "/faults";
/// The failpoint bounds the console applies (`nv-stx-console-proto` `envelope.rs` `MAX_FAILPOINT_LEN`,
/// `MAX_FAILPOINT_PART_LEN`).
const MAX_FAILPOINT_LEN: usize = 128;
const MAX_FAILPOINT_PART_LEN: usize = 64;
/// The console's bound on a service, an instance, an error code and a budget resource (`MAX_FAULT_NAME_LEN`).
const MAX_FAULT_NAME_LEN: usize = 64;
/// The console's bound on `p`'s fraction digits (`MAX_P_FRACTION_DIGITS`).
const MAX_P_FRACTION_DIGITS: usize = 6;
/// The console's fault bounds (`FAULT_DELAY_MS`, `FAULT_REORDER_WINDOW`, `FAULT_NTH`, `FAULT_AFTER_MS`,
/// `FAULT_MAX_HITS`, `FAULT_EXPIRES_MS`).
const FAULT_DELAY_MS: std::ops::RangeInclusive<u32> = 1..=60_000;
const FAULT_REORDER_WINDOW: std::ops::RangeInclusive<u32> = 1..=1024;
const FAULT_NTH: std::ops::RangeInclusive<u32> = 1..=1_000_000;
const FAULT_AFTER_MS: std::ops::RangeInclusive<u32> = 1..=3_600_000;
const FAULT_MAX_HITS: std::ops::RangeInclusive<u32> = 1..=1_000_000;
const FAULT_EXPIRES_MS: std::ops::RangeInclusive<u32> = 1..=3_600_000;
/// The console's bound on a selector's key prefix, in bytes (`nv-stx-console-proto` `MAX_FAULT_KEY_PREFIX`).
const MAX_FAULT_KEY_PREFIX: usize = 1024;
/// The one service whose faults take a selector, and must (the console's `STORAGE_SERVICE`).
const STORAGE_SERVICE: &str = "nv-stx-storage";

/// The options of `create`; each takes a value, as `profile::parse`'s option scan assumes.
pub(crate) const FLAGS: [&str; 12] = [
    "--failpoint",
    "--fault-card",
    "--fault-service",
    "--fault-instance",
    "--fault-action",
    "--fault-trigger",
    "--fault-max-hits",
    "--fault-expires",
    "--fault-cleanup",
    "--fault-selector-namespace",
    "--fault-selector-bucket",
    "--fault-selector-key-prefix",
];

pub(super) const USAGE: &str = "console dev faults serves `create <ds> --failpoint <a.b.c> --fault-card <nd_…> --fault-service \
                     <svc> [--fault-instance <inst>] --fault-action <ACTION> --fault-trigger <TRIGGER> \
                     --fault-max-hits <1-1000000> --fault-expires <1-3600000> [--fault-cleanup \
                     auto|on_session_stop] [--fault-selector-namespace <ns_…> --fault-selector-bucket <bk_…> \
                     --fault-selector-key-prefix <prefix>]` (the selector exactly with --fault-service nv-stx-storage), \
                     `list <ds>`, `show <ds> <seq>` and `remove <ds> <seq>`";

const SELECTOR_USAGE: &str = "--fault-selector-namespace <ns_…>, --fault-selector-bucket <bk_…> and \
                              --fault-selector-key-prefix <1-1024 bytes> are given all together, and exactly when \
                              --fault-service is nv-stx-storage";

const ACTION_USAGE: &str = "--fault-action is `delay:<1-60000>`, `error:<CODE>`, `exhaust_budget:<resource>`, \
                            `reorder:<1-1024>`, `kill_process`, `drop_connection`, `withhold_destination` or `crash`";

const TRIGGER_USAGE: &str = "--fault-trigger is `always`, `nth:<1-1000000>`, `probability:<p>:<seed>` (p a decimal \
                             above 0 and at most 1 with up to 6 fraction digits, seed a decimal u64) or \
                             `after:<1-3600000>`";

/// A `console dev faults` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DevFaultsCommand {
    /// `create <ds> …` (boxed: the body is far larger than the other verbs).
    Create(Box<Create>),
    /// `list <ds>`.
    List(String),
    /// `show <ds> <seq>`.
    Show(String, u32),
    /// `remove <ds> <seq>`.
    Remove(String, u32),
}

/// A checked `create`: the session and the exact body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Create {
    /// The session, canonical `ds_…`.
    ds: String,
    /// The request body, in the console's `FaultRequest` shape.
    body: FaultBody,
}

/// The console's `FaultRequest` (`deny_unknown_fields`): `cleanup` is left out when not given.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct FaultBody {
    failpoint: String,
    target: TargetBody,
    action: Action,
    trigger: Trigger,
    lifetime: LifetimeBody,
    #[serde(skip_serializing_if = "Option::is_none")]
    cleanup: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    selector: Option<SelectorBody>,
}

/// The console's `FaultSelector`: canonical `ns_…` and `bk_…` text, the key prefix as given. `Debug` prints the
/// prefix's length only (it is tenant object-key data, as the console's own `Debug` treats it).
#[derive(Clone, PartialEq, Eq, Serialize)]
struct SelectorBody {
    namespace_id: String,
    bucket_id: String,
    key_prefix: String,
}

impl std::fmt::Debug for SelectorBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SelectorBody")
            .field("namespace_id", &self.namespace_id)
            .field("bucket_id", &self.bucket_id)
            .field("key_prefix_len", &self.key_prefix.len())
            .finish()
    }
}

/// The console's `FaultTarget`: `instance` only when given.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct TargetBody {
    node_id: String,
    service: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    instance: Option<String>,
}

/// The console's `FaultLifetime`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct LifetimeBody {
    max_hits: u32,
    expires_ms: u32,
}

/// `{"ms": N}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Ms {
    ms: u32,
}

/// `{"code": "CODE"}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Code {
    code: String,
}

/// `{"resource": "r"}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Resource {
    resource: String,
}

/// `{"window": N}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Window {
    window: u32,
}

/// `{"n": N}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Nth {
    n: u32,
}

/// `{"p": "p", "seed": "S"}`: `p` the exact decimal string as given; `seed` a canonical decimal `u64` sent as a JSON
/// string (the console's `FaultProbability`, read by its `seed_of`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct Probability {
    p: String,
    seed: String,
}

/// The console's `FaultAction`, externally tagged the same way: a unit variant is a bare string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Action {
    Delay(Ms),
    Error(Code),
    KillProcess,
    DropConnection,
    ExhaustBudget(Resource),
    WithholdDestination,
    Reorder(Window),
    Crash,
}

/// The console's `FaultTrigger`, externally tagged as [`Action`] is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Trigger {
    Always,
    Nth(Nth),
    Probability(Probability),
    After(Ms),
}

/// The console's `FaultCleanup` serde names (`rename_all = "snake_case"`).
const CLEANUPS: [&str; 2] = ["auto", "on_session_stop"];

/// The console's `fault_name`: 1-[`MAX_FAULT_NAME_LEN`] bytes, the first passing `first` and every byte `rest`.
fn fault_name(s: &str, first: impl Fn(u8) -> bool, rest: impl Fn(u8) -> bool) -> bool {
    (1..=MAX_FAULT_NAME_LEN).contains(&s.len())
        && s.bytes().next().is_some_and(first)
        && s.bytes().all(rest)
}

/// `[a-z0-9._-]`.
fn name_byte(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
}

/// The console's `valid_failpoint`: three dot-separated parts, each 1-64 bytes of `[a-z0-9_]` starting with a letter,
/// 1-128 bytes in all.
fn valid_failpoint(s: &str) -> bool {
    let part = |p: &str| {
        (1..=MAX_FAILPOINT_PART_LEN).contains(&p.len())
            && p.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
            && p.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    };
    let mut parts = s.split('.');
    (1..=MAX_FAILPOINT_LEN).contains(&s.len())
        && matches!(
            (parts.next(), parts.next(), parts.next(), parts.next()),
            (Some(a), Some(b), Some(c), None) if part(a) && part(b) && part(c)
        )
}

/// The console's `valid_service`: 1-64 bytes of `[a-z0-9._@-]` starting with a letter.
fn valid_service(s: &str) -> bool {
    fault_name(s, |b| b.is_ascii_lowercase(), |b| name_byte(b) || b == b'@')
}

/// The console's `valid_instance` (also an `exhaust_budget` resource): 1-64 bytes of `[a-z0-9._-]`.
fn valid_instance(s: &str) -> bool {
    fault_name(s, name_byte, name_byte)
}

/// The console's `valid_error_code`: `[A-Z][A-Z0-9_]{0,63}`.
fn valid_error_code(s: &str) -> bool {
    fault_name(
        s,
        |b| b.is_ascii_uppercase(),
        |b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_',
    )
}

/// The console's `valid_probability`: `^(0(\.[0-9]{1,6})?|1(\.0{1,6})?)$` and strictly above 0.
fn valid_probability(p: &str) -> bool {
    let (int, frac) = match p.split_once('.') {
        None => (p, None),
        Some((i, f)) => (i, Some(f)),
    };
    let digits = |f: &str| {
        (1..=MAX_P_FRACTION_DIGITS).contains(&f.len()) && f.bytes().all(|b| b.is_ascii_digit())
    };
    match (int, frac) {
        ("0", Some(f)) => digits(f) && f.bytes().any(|b| b != b'0'),
        ("1", None) => true,
        ("1", Some(f)) => digits(f) && f.bytes().all(|b| b == b'0'),
        _ => false,
    }
}

/// A decimal number in canonical form: digits only, no sign, no leading zero unless it is `0` itself.
fn canonical_decimal(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'))
}

/// A canonical decimal `u32` within `range`.
fn bounded(s: &str, range: &std::ops::RangeInclusive<u32>) -> Option<u32> {
    canonical_decimal(s)
        .then(|| s.parse().ok())
        .flatten()
        .filter(|n| range.contains(n))
}

/// A canonical decimal `u64`.
fn seed(s: &str) -> Option<u64> {
    canonical_decimal(s).then(|| s.parse().ok()).flatten()
}

/// A fault's sequence number in the console's `seq` text form: 1-10 digits without a leading zero, at most `u32::MAX`.
fn fault_seq(s: &str) -> Option<u32> {
    (!s.is_empty() && s.len() <= 10 && s.bytes().all(|b| b.is_ascii_digit()) && !s.starts_with('0'))
        .then(|| s.parse().ok())
        .flatten()
}

/// `--fault-action`'s word.
fn action(w: &str) -> Option<Action> {
    Some(match w.split_once(':') {
        None => match w {
            "kill_process" => Action::KillProcess,
            "drop_connection" => Action::DropConnection,
            "withhold_destination" => Action::WithholdDestination,
            "crash" => Action::Crash,
            _ => return None,
        },
        Some(("delay", ms)) => Action::Delay(Ms {
            ms: bounded(ms, &FAULT_DELAY_MS)?,
        }),
        Some(("error", code)) => Action::Error(Code {
            code: valid_error_code(code).then(|| code.to_owned())?,
        }),
        Some(("exhaust_budget", r)) => Action::ExhaustBudget(Resource {
            resource: valid_instance(r).then(|| r.to_owned())?,
        }),
        Some(("reorder", window)) => Action::Reorder(Window {
            window: bounded(window, &FAULT_REORDER_WINDOW)?,
        }),
        Some(_) => return None,
    })
}

/// `--fault-trigger`'s word.
fn trigger(w: &str) -> Option<Trigger> {
    Some(match w.split_once(':') {
        None if w == "always" => Trigger::Always,
        None => return None,
        Some(("nth", n)) => Trigger::Nth(Nth {
            n: bounded(n, &FAULT_NTH)?,
        }),
        Some(("probability", rest)) => {
            let (p, s) = rest.split_once(':')?;
            Trigger::Probability(Probability {
                p: valid_probability(p).then(|| p.to_owned())?,
                seed: seed(s)?.to_string(),
            })
        }
        Some(("after", ms)) => Trigger::After(Ms {
            ms: bounded(ms, &FAULT_AFTER_MS)?,
        }),
        Some(_) => return None,
    })
}

fn session_id(s: &str) -> Result<String, String> {
    DevSessionId::parse_text(s)
        .map(|d| d.to_text())
        .map_err(|_| format!("{s} is not a development session ID (ds_…)"))
}

fn seq_arg(n: &str) -> Result<u32, String> {
    fault_seq(n).ok_or_else(|| format!("{n} is not a fault's sequence number (1 to {})", u32::MAX))
}

/// The selector of a fault on `service`, from the three selector options (`None` each when not given), to the
/// console's rule: all three exactly when `service` is [`STORAGE_SERVICE`], none otherwise.
fn selector(
    service: &str,
    namespace: Option<&str>,
    bucket: Option<&str>,
    prefix: Option<&str>,
) -> Result<Option<SelectorBody>, String> {
    match (service == STORAGE_SERVICE, namespace, bucket, prefix) {
        (false, None, None, None) => Ok(None),
        (true, Some(ns), Some(bk), Some(p)) => {
            let namespace_id = NamespaceId::parse_text(ns)
                .map_err(|_| {
                    format!("--fault-selector-namespace {ns} is not a namespace ID (ns_…)")
                })?
                .to_text();
            let bucket_id = BucketId::parse_text(bk)
                .map_err(|_| format!("--fault-selector-bucket {bk} is not a bucket ID (bk_…)"))?
                .to_text();
            if !(1..=MAX_FAULT_KEY_PREFIX).contains(&p.len()) {
                return Err(format!(
                    "--fault-selector-key-prefix is 1-{MAX_FAULT_KEY_PREFIX} bytes"
                ));
            }
            Ok(Some(SelectorBody {
                namespace_id,
                bucket_id,
                key_prefix: p.to_owned(),
            }))
        }
        _ => Err(SELECTOR_USAGE.to_owned()),
    }
}

/// The twelve option slots of `create`, each given at most once.
#[derive(Default)]
struct Given<'a> {
    failpoint: Option<&'a str>,
    card: Option<&'a str>,
    service: Option<&'a str>,
    instance: Option<&'a str>,
    action: Option<&'a str>,
    trigger: Option<&'a str>,
    max_hits: Option<&'a str>,
    expires: Option<&'a str>,
    cleanup: Option<&'a str>,
    selector_namespace: Option<&'a str>,
    selector_bucket: Option<&'a str>,
    selector_key_prefix: Option<&'a str>,
}

fn create(ds: &str, flags: &[(&str, &str)]) -> Result<Create, String> {
    let mut g = Given::default();
    for &(f, v) in flags {
        if v.starts_with('-') {
            return Err(format!("{f} takes a value that does not start with `-`"));
        }
        let slot = match f {
            "--failpoint" => &mut g.failpoint,
            "--fault-card" => &mut g.card,
            "--fault-service" => &mut g.service,
            "--fault-instance" => &mut g.instance,
            "--fault-action" => &mut g.action,
            "--fault-trigger" => &mut g.trigger,
            "--fault-max-hits" => &mut g.max_hits,
            "--fault-expires" => &mut g.expires,
            "--fault-cleanup" => &mut g.cleanup,
            "--fault-selector-namespace" => &mut g.selector_namespace,
            "--fault-selector-bucket" => &mut g.selector_bucket,
            "--fault-selector-key-prefix" => &mut g.selector_key_prefix,
            _ => {
                return Err(format!("{f} does not apply to `console dev faults create`"));
            }
        };
        if slot.replace(v).is_some() {
            return Err(format!("{f} given twice"));
        }
    }
    let ds = session_id(ds)?;
    let failpoint = g.failpoint.ok_or("create needs --failpoint <a.b.c>")?;
    if !valid_failpoint(failpoint) {
        return Err(format!(
            "--failpoint is `<domain>.<step>.<point>`: three parts of 1-{MAX_FAILPOINT_PART_LEN} bytes of [a-z0-9_], \
             each starting with a letter, 1-{MAX_FAILPOINT_LEN} bytes in all"
        ));
    }
    let card = g.card.ok_or("create needs --fault-card <nd_…>")?;
    // the console compares canonical IDs (`FaultRequest::check`)
    let node_id = NodeId::parse_text(card)
        .map_err(|_| format!("--fault-card {card} is not a node ID (nd_…)"))?
        .to_text();
    let service = g.service.ok_or("create needs --fault-service <svc>")?;
    if !valid_service(service) {
        return Err(format!(
            "--fault-service is 1-{MAX_FAULT_NAME_LEN} bytes of [a-z0-9._@-] starting with a letter"
        ));
    }
    if g.instance.is_some_and(|i| !valid_instance(i)) {
        return Err(format!(
            "--fault-instance is 1-{MAX_FAULT_NAME_LEN} bytes of [a-z0-9._-]"
        ));
    }
    let selector = selector(
        service,
        g.selector_namespace,
        g.selector_bucket,
        g.selector_key_prefix,
    )?;
    let action =
        action(g.action.ok_or("create needs --fault-action <ACTION>")?).ok_or(ACTION_USAGE)?;
    let trigger =
        trigger(g.trigger.ok_or("create needs --fault-trigger <TRIGGER>")?).ok_or(TRIGGER_USAGE)?;
    let max_hits = g
        .max_hits
        .ok_or("create needs --fault-max-hits <1-1000000>")?;
    let max_hits = bounded(max_hits, &FAULT_MAX_HITS).ok_or_else(|| {
        format!(
            "--fault-max-hits is a decimal {} to {}",
            FAULT_MAX_HITS.start(),
            FAULT_MAX_HITS.end()
        )
    })?;
    let expires = g
        .expires
        .ok_or("create needs --fault-expires <1-3600000>")?;
    let expires_ms = bounded(expires, &FAULT_EXPIRES_MS).ok_or_else(|| {
        format!(
            "--fault-expires is decimal milliseconds, {} to {}",
            FAULT_EXPIRES_MS.start(),
            FAULT_EXPIRES_MS.end()
        )
    })?;
    let cleanup = g
        .cleanup
        .map(|c| {
            CLEANUPS
                .into_iter()
                .find(|s| *s == c)
                .ok_or_else(|| format!("--fault-cleanup {c}: `auto` or `on_session_stop`"))
        })
        .transpose()?;
    Ok(Create {
        ds,
        body: FaultBody {
            failpoint: failpoint.to_owned(),
            target: TargetBody {
                node_id,
                service: service.to_owned(),
                instance: g.instance.map(str::to_owned),
            },
            action,
            trigger,
            lifetime: LifetimeBody {
                max_hits,
                expires_ms,
            },
            cleanup,
            selector,
        },
    })
}

/// Parses the words after `console dev faults`, with the create options in the order given.
///
/// # Errors
/// A usage message.
pub(crate) fn parse(words: &[&str], flags: &[(&str, &str)]) -> Result<DevFaultsCommand, String> {
    if let (Some((f, _)), false) = (flags.first(), matches!(words, ["create", _])) {
        return Err(format!("{f} belongs to `console dev faults create` only"));
    }
    Ok(match words {
        ["create", ds] => DevFaultsCommand::Create(Box::new(create(ds, flags)?)),
        ["list", ds] => DevFaultsCommand::List(session_id(ds)?),
        ["show", ds, n] => DevFaultsCommand::Show(session_id(ds)?, seq_arg(n)?),
        ["remove", ds, n] => DevFaultsCommand::Remove(session_id(ds)?, seq_arg(n)?),
        _ => return Err(USAGE.to_owned()),
    })
}

/// Runs `d` against the console of `c` (`host` its `host:port`).
pub(crate) fn run(
    c: &ConsoleRemote,
    d: &DevFaultsCommand,
    host: &str,
    token: Option<&str>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let (head, payload, lost) = match d {
        DevFaultsCommand::List(ds) => {
            let path = format!("{DEV_SESSIONS_PATH}/{ds}{FAULTS_SUFFIX}");
            (get_request(&path, host, token, USER_AGENT).ok(), None, None)
        }
        DevFaultsCommand::Show(ds, n) => {
            let path = format!("{DEV_SESSIONS_PATH}/{ds}{FAULTS_SUFFIX}/{n}");
            (get_request(&path, host, token, USER_AGENT).ok(), None, None)
        }
        DevFaultsCommand::Create(s) => {
            let Ok(body) = serde_json::to_string(&s.body) else {
                let _ = writeln!(err, "nv-stxctl: the fault request could not be encoded");
                return EXIT_USAGE;
            };
            let path = format!("{DEV_SESSIONS_PATH}/{}{FAULTS_SUFFIX}", s.ds);
            (
                head_for("POST", &path, host, token, Some(body.len())),
                Some(body),
                Some(format!(
                    "the console may have recorded and armed the fault: `console dev faults list {}` tells; creating \
                     it again arms a second fault",
                    s.ds
                )),
            )
        }
        DevFaultsCommand::Remove(ds, n) => {
            let path = format!("{DEV_SESSIONS_PATH}/{ds}{FAULTS_SUFFIX}/{n}");
            (
                head_for("DELETE", &path, host, token, None),
                None,
                Some(format!(
                    "the console may have removed the fault: `console dev faults show {ds} {n}` tells; removing it \
                     again answers the same record"
                )),
            )
        }
    };
    let Some(head) = head else {
        let _ = writeln!(err, "nv-stxctl: {host}: not a valid request");
        return EXIT_USAGE;
    };
    let parts: Vec<&[u8]> = [Some(head.as_bytes()), payload.as_deref().map(str::as_bytes)]
        .into_iter()
        .flatten()
        .collect();
    match send(c, &parts) {
        Ok((status, b)) => answer(c, host, status, &b, out, err),
        Err(f) => {
            // a lost answer to a write is never "nothing done" (per SEAM-20 INV-ERR-14)
            if let (true, Some(what)) = (f.sent, &lost) {
                let _ = writeln!(err, "nv-stxctl: {what}");
            }
            failed(host, &f, lost.is_some(), err)
        }
    }
}
