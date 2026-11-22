//! `nv-stxctl console dev sessions …` (WP-D1-04 with WP-D1-14's console authority): the PDK console's development
//! sessions (`/dev/v1/sessions`, per SEAM-17 §3.18.5 and SEAM-23 §3.20.1), through the console client of [`super`].
//!
//! - `console dev sessions create --card nd_… [--card nd_…]… --workspace <ws> --operations <a,b,…>
//!   [--endpoint-allow <e>]… [--ttl <s>] [--ssh-recovery-host-key SHA256:… --ssh-recovery-account <acct>
//!   --ssh-recovery-actions inspect[,restart] [--ssh-recovery-card nd_…]]`: `POST /dev/v1/sessions` `{cards,
//!   workspace, permitted_operations, external_test_endpoints, ttl_s, ssh_recovery}` (`ttl_s` only when `--ttl` is
//!   given; the console's default is 8 h). `ssh_recovery` (SEAM-17 §3.18.5 `SshRecoveryScope`, S2.12) is sent only
//!   when the `--ssh-recovery-*` options are given, and then the host key, account and actions are all required: the
//!   one session card SSH/OS recovery may reach (`--ssh-recovery-card`, which may be left out when the session pins
//!   one card), its pinned SSH host key fingerprint, the login account and the allowed actions. The console adds the
//!   card's registered management-key fingerprint itself. On 201 the session view is printed.
//! - `console dev sessions list`: `GET /dev/v1/sessions`, the caller's own sessions.
//! - `console dev sessions show <ds>`: `GET /dev/v1/sessions/{ds}`.
//! - `console dev sessions start <ds>`: `POST /dev/v1/sessions/{ds}/start` `{}`. The console pins each session card's
//!   development epoch from its live channel and makes the session active; a card that is not connected, not in
//!   development mode or does not delegate `dev` refuses the whole start. A repeat on an active session answers it
//!   unchanged. Only the session's creator may start it.
//! - `console dev sessions stop <ds>`: `POST /dev/v1/sessions/{ds}/stop` `{}`. Only the session's creator may stop it;
//!   a repeat (or an already stopped session) answers the session unchanged.
//! - `console dev sessions readiness <ds>`: `GET /dev/v1/sessions/{ds}/readiness`, each session card's five readiness
//!   states (core installed, card registered, development enabled, development channel authenticated, data stack
//!   ready), as the console sees them now.
//! - `console dev sessions capabilities <ds> <nd>` and `state <ds> <nd>`: `GET /dev/v1/sessions/{ds}/cards/{nd}/
//!   capabilities` (or `/state`). The console relays `dev.capabilities.get` (or `dev.state.snapshot`) to that card of
//!   the caller's active session and prints the card's answer: its development ops, debug levels and fault points, or
//!   its generations, mode, development epoch, journal sequence and loaded core. Reads only; a card refusal passes
//!   through with the card's code, and a card that does not answer in time is `CON_REQUEST_EXPIRED`.
//! - `console dev sessions processes <ds> <nd>`: `GET /dev/v1/sessions/{ds}/cards/{nd}/processes`, the same read for
//!   `dev.processes.list`: the card's hosted provider processes, each with its state, the admitted release of the
//!   session up now and its uptime in seconds. Providers only in this build: plugin workers are not listed.
//! - `console dev sessions dumps list <ds> <nd>`: `GET /dev/v1/sessions/{ds}/cards/{nd}/dumps`, the same read for
//!   `dev.dumps.list`: the controlled dumps the card holds, from their capture labels (S2.11 slice 2).
//! - `console dev sessions dumps capture <ds> <nd> --installation <in_…>`:
//!   `POST /dev/v1/sessions/{ds}/cards/{nd}/dumps` `{installation_id}`. The console relays `dev.dumps.capture` and the card writes a core dump of that installation's
//!   provider process while it keeps running; the capture's ID, size, SHA-256 and truncated bytes are printed. Each
//!   call is a new capture; a lost answer is `outcome_unknown` (12): the card may have written the dump.
//! - `console dev sessions profiles start <ds> <nd> --installation <in_…> --seconds <1..=5> [--hz <1..=999>]`:
//!   `POST /dev/v1/sessions/{ds}/cards/{nd}/profiles` `{installation_id, seconds, hz}` (S2.11 slice 3). The card
//!   samples that installation's provider process (`perf record`, 99 Hz when `--hz` is absent) and answers when done;
//!   the profile's ID, size, SHA-256, seconds and frequency are printed. It is listed by `dumps list` (kind `profile`)
//!   and fetched by `dumps fetch`. A lost answer is `outcome_unknown` (12).
//! - `console dev sessions dumps fetch <ds> <nd> <cp_…> --out <file>`: `GET /dev/v1/sessions/{ds}/cards/{nd}/dumps/
//!   {cp}/core?offset=&length=61440`, repeated until the card's whole core file is read (S2.11 slice 2b). The file is
//!   created new, mode 0600 (an existing path is refused before any connection); the first chunk names the core's size
//!   and its SHA-256 from the card's `tel.capture.created` record, and the whole file must match both, else it is
//!   removed and the exit is 14 (integrity). The core may hold the provider's secrets: keep the file private.
//! - `console dev sessions test-clock get <ds> <nd>`: `GET /dev/v1/sessions/{ds}/cards/{nd}/test-clock` (SEAM-06
//!   test-clock slice (c)), the same read for `dev.test_clock.get`: the card's development test-clock script
//!   `{offset_ms, uncertainty_ms, steps: [{at_ms, jump_ms}]}`, the 64-bit members decimal strings. A card with no
//!   script answers the concealed 404 (5), as the console relays it.
//! - `console dev sessions test-clock set <ds> <nd> --file <script.json>`: `PUT /dev/v1/sessions/{ds}/cards/{nd}/
//!   test-clock` with the file's script. The file is a regular file of at most [`MAX_TEST_CLOCK_FILE`] bytes holding
//!   exactly the console's `TestClockView` form (no other member; `offset_ms` and each `jump_ms` a canonical i64
//!   decimal string, each `at_ms` a canonical u64 one, `uncertainty_ms` a u32 JSON integer), read and checked before
//!   any connection (else exit 2, nothing sent); the script is sent re-serialized from those checked members. The
//!   bounds (step count, order, zero jumps, uncertainty) are the card's, which refuses a script out of them with
//!   `MGT_FIELD_INVALID` (2). The card's 200 (the script its storage now holds) is printed. A lost answer is
//!   `outcome_unknown` (12): the card may have installed the script; read it back with `test-clock get`.
//! - `console dev sessions reset <ds>` and `reseed <ds>`: `POST /dev/v1/sessions/{ds}/reset` (or `/reseed`) `{}`. The
//!   console records the session's next workspace generation; the card side stays `pending` until the card frame
//!   exists. Each call is a new generation; a created or active session only.
//!
//! Every argument is checked to the console's own bounds and forms before any connection (exit 2, nothing sent):
//! 1-16 distinct cards, each a node ID; a workspace and each operation 1-64 of `[a-z0-9._-]`; 1-64 operations; at most
//! 16 endpoints, each 1-256 bytes of printable ASCII without spaces; a ttl of 60-86400 seconds; a session ID that is a
//! `ds_…` ID and a card that is an `nd_…` ID, so no ID can reshape the path; an SSH host key fingerprint in OpenSSH's SHA-256 form (`SHA256:` and
//! 43 base64), a login account (`[a-z_][a-z0-9_-]{0,31}`), 1-2 distinct actions of `inspect` and `restart`, and a
//! recovery card that is one of the session's cards (named when the session has several). The nine create options
//! belong to `create` only; `--installation`, exactly once and an `in_…` ID, belongs to `dumps capture` and `profiles
//! start` only, and `--seconds` (1-5) and `--hz` (1-999), each at most once, to `profiles start` only; `--file`,
//! exactly once, belongs to `test-clock set` only.
//!
//! What the console answers (exits per SEAM-20 §3.26 through `problem_exit`): only a `pdk` console serves `/dev/v1`,
//! and any other answers the concealed 404 (5); a card the console has not registered is the concealed 404 (5); a
//! card whose binding does not delegate `dev` is `CON_ACTION_NOT_DELEGATED` (4); another administrator's session, or
//! none, is the concealed 404 (5) on show, start, stop, reset and reseed alike, and on a card read so is a session that
//! is not active or does not pin the card. A lost answer to create, start, stop,
//! reset, reseed, a dump capture, a profile or a test-clock set is `outcome_unknown` (12), with a stderr line saying
//! what the console or the card may have done.

use std::io::Write;
use std::ops::RangeInclusive;

use nv_stx_mgmt_api::health::get_request;
use nv_stx_types::id::{CaptureId, DevSessionId, InstallationId, NodeId};

use super::{ConsoleRemote, USER_AGENT, answer, failed, head_for, send};
use crate::remote::{EXIT_INTERNAL, EXIT_USAGE};

/// SEAM-20 CLI exit 14, integrity failure: the fetched core does not match the card's record.
const EXIT_INTEGRITY: u8 = 14;

/// The session collection (`D/sessions`, per SEAM-17 §3.18.5).
const DEV_SESSIONS_PATH: &str = "/dev/v1/sessions";
/// The `D/start` and `D/stop` suffixes.
const START_SUFFIX: &str = "/start";
const STOP_SUFFIX: &str = "/stop";
/// The `D/reset` and `D/reseed` suffixes.
const RESET_SUFFIX: &str = "/reset";
const RESEED_SUFFIX: &str = "/reseed";
/// The `D/readiness` suffix.
const READINESS_SUFFIX: &str = "/readiness";
/// The segment before a card, and the card-read suffixes (`D/cards/{node_id}/capabilities`, `…/state` and
/// `…/processes`).
const CARDS_SEGMENT: &str = "/cards/";
const CAPABILITIES_SUFFIX: &str = "/capabilities";
const STATE_SUFFIX: &str = "/state";
const PROCESSES_SUFFIX: &str = "/processes";
/// `D/cards/{node_id}/dumps`: `GET` lists the card's dumps, `POST` captures one.
const DUMPS_SUFFIX: &str = "/dumps";
/// The option of `dumps capture`.
const INSTALLATION_FLAG: &str = "--installation";
/// The options of `profiles start` besides `--installation` (each takes a value).
pub(crate) const PROFILE_FLAGS: [&str; 2] = ["--seconds", "--hz"];
/// `D/cards/{node_id}/profiles`: `POST` takes one profile.
const PROFILES_SUFFIX: &str = "/profiles";
/// The option of `dumps fetch`.
const OUT_FLAG: &str = "--out";
/// `D/cards/{node_id}/test-clock`: `GET` reads the card's development test-clock script, `PUT` sets one.
const TEST_CLOCK_SUFFIX: &str = "/test-clock";
/// The option of `test-clock set`: the script's JSON file.
const FILE_FLAG: &str = "--file";
/// The largest script file `test-clock set` reads, the bound of the console's other `--file` documents. The largest
/// script the card accepts (16 steps), even pretty-printed, is a few KiB.
pub(crate) const MAX_TEST_CLOCK_FILE: u64 = 64 * 1024;
/// The bytes `dumps fetch` asks for per request (`nv_stx_console_proto::envelope::MAX_DEV_DUMP_CHUNK`).
const FETCH_CHUNK: u64 = 61_440;
/// The longest core `dumps fetch` accepts (`nv_stx_config::dev_dump::MAX_CORE_FILE_BYTES`: 512 MiB + 4 MiB).
const MAX_CORE_FILE: u64 = (512 << 20) + (4 << 20);
/// The console's bounds (`nv-stx-console` `api/dev.rs` `create`).
const MAX_CARDS: usize = 16;
const MAX_OPERATIONS: usize = 64;
const MAX_ENDPOINTS: usize = 16;
const MAX_ENDPOINT_LEN: usize = 256;
const TTL_S: RangeInclusive<u64> = 60..=86_400;

/// The options of `create`; each takes a value, as `profile::parse`'s option scan assumes.
pub(crate) const FLAGS: [&str; 9] = [
    "--card",
    "--workspace",
    "--operations",
    "--endpoint-allow",
    "--ttl",
    "--ssh-recovery-card",
    "--ssh-recovery-host-key",
    "--ssh-recovery-account",
    "--ssh-recovery-actions",
];
/// The OS actions an SSH recovery scope may allow (the console's `OsActionKind`).
const OS_ACTIONS: [&str; 2] = ["inspect", "restart"];

pub(super) const USAGE: &str = "console dev sessions serves `create --card nd_… [--card …] --workspace <ws> --operations \
                     <a,b,…> [--endpoint-allow <e>]… [--ttl <s>] [--ssh-recovery-host-key SHA256:… \
                     --ssh-recovery-account <acct> --ssh-recovery-actions inspect[,restart] \
                     [--ssh-recovery-card nd_…]]`, `list`, `show <ds>`, `readiness <ds>`, \
                     `capabilities <ds> <nd>`, `state <ds> <nd>`, `dumps list <ds> <nd>`, `dumps capture <ds> <nd> \
                     --installation <in_…>`, `dumps fetch <ds> <nd> <cp_…> --out <file>`, `processes <ds> <nd>` \
                     (providers only in this build), `profiles start <ds> <nd> --installation <in_…> --seconds <1..=5> \
                     [--hz <1..=999>]`, `test-clock get <ds> <nd>`, `test-clock set <ds> <nd> --file <script.json>`, \
                     `start <ds>`, `stop <ds>`, `reset <ds>` and `reseed <ds>`";

/// A `console dev sessions` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DevSessionsCommand {
    /// `create …`.
    Create(Create),
    /// `list`.
    List,
    /// `show <ds>`.
    Show(String),
    /// `start <ds>`.
    Start(String),
    /// `stop <ds>`.
    Stop(String),
    /// `reset <ds>`.
    Reset(String),
    /// `reseed <ds>`.
    Reseed(String),
    /// `readiness <ds>`.
    Readiness(String),
    /// `capabilities <ds> <nd>`: the session, then the card.
    Capabilities(String, String),
    /// `state <ds> <nd>`: the session, then the card.
    State(String, String),
    /// `processes <ds> <nd>`: the session, then the card.
    Processes(String, String),
    /// `dumps list <ds> <nd>`: the session, then the card.
    DumpsList(String, String),
    /// `dumps capture <ds> <nd> --installation <in_…>`: the session, the card, then the installation.
    DumpsCapture(String, String, String),
    /// `dumps fetch <ds> <nd> <cp_…> --out <file>`: the session, the card, the capture, then the new file.
    DumpsFetch(String, String, String, std::path::PathBuf),
    /// `profiles start <ds> <nd> --installation <in_…> --seconds <s> [--hz <hz>]`: the session, the card, the
    /// installation, the seconds and the frequency.
    ProfilesStart(String, String, String, u64, u64),
    /// `test-clock get <ds> <nd>`: the session, then the card.
    TestClockGet(String, String),
    /// `test-clock set <ds> <nd> --file <script.json>`: the session, the card, then the script's file (read and
    /// checked by [`run`], before any connection).
    TestClockSet(String, String, std::path::PathBuf),
}

/// A checked `create` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Create {
    /// The cards, canonical `nd_…`, in the order given.
    cards: Vec<String>,
    /// The disposable workspace.
    workspace: String,
    /// The permitted operations, in the order given.
    operations: Vec<String>,
    /// The external test endpoints, in the order given.
    endpoints: Vec<String>,
    /// The lifetime; `None` leaves the console's default.
    ttl_s: Option<u64>,
    /// The SSH recovery scope; `None` grants none.
    ssh_recovery: Option<SshRecovery>,
}

/// A checked `ssh_recovery` scope (the console's `SshRecoveryRequest`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SshRecovery {
    /// The card, canonical `nd_…`; `None` lets the console take the session's only card.
    card: Option<String>,
    /// `SHA256:` and 43 base64, as `ssh-keygen -l -E sha256` prints it.
    host_key_sha256: String,
    /// The login account on the card.
    account: String,
    /// The allowed actions, in the order given.
    actions: Vec<String>,
}

/// OpenSSH's SHA-256 fingerprint form: `SHA256:` and 43 unpadded base64 characters.
fn host_key_fingerprint(s: &str) -> bool {
    s.strip_prefix("SHA256:").is_some_and(|b| {
        b.len() == 43
            && b.bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
    })
}

/// A login name: `[a-z_][a-z0-9_-]{0,31}`.
fn account(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// The `--ssh-recovery-*` options, checked against the session's `cards`: `None` when none was given.
fn ssh_recovery(
    cards: &[String],
    card: Option<&str>,
    host_key: Option<&str>,
    acct: Option<&str>,
    actions: Option<&str>,
) -> Result<Option<SshRecovery>, String> {
    if card.is_none() && host_key.is_none() && acct.is_none() && actions.is_none() {
        return Ok(None);
    }
    let card = card
        .map(|c| {
            NodeId::parse_text(c)
                .map(|n| n.to_text())
                .map_err(|_| format!("--ssh-recovery-card {c} is not a node ID (nd_…)"))
        })
        .transpose()?;
    match &card {
        Some(c) if !cards.contains(c) => {
            return Err(format!(
                "--ssh-recovery-card {c} is not one of the session's --card"
            ));
        }
        None if cards.len() > 1 => {
            return Err("a session with several --card needs --ssh-recovery-card".to_owned());
        }
        _ => {}
    }
    let host_key_sha256 = host_key
        .filter(|h| host_key_fingerprint(h))
        .ok_or("SSH recovery needs --ssh-recovery-host-key SHA256:<43 base64>, as ssh-keygen -l -E sha256 prints it")?
        .to_owned();
    let account = acct
        .filter(|a| account(a))
        .ok_or("SSH recovery needs --ssh-recovery-account <login>: [a-z_][a-z0-9_-]{0,31}")?
        .to_owned();
    let actions: Vec<String> = actions
        .ok_or("SSH recovery needs --ssh-recovery-actions inspect[,restart]")?
        .split(',')
        .map(str::to_owned)
        .collect();
    let distinct = actions
        .iter()
        .enumerate()
        .all(|(i, a)| !actions.iter().take(i).any(|b| b == a));
    if !distinct || !actions.iter().all(|a| OS_ACTIONS.contains(&a.as_str())) {
        return Err(
            "--ssh-recovery-actions is inspect, restart or both, each once, comma-separated"
                .to_owned(),
        );
    }
    Ok(Some(SshRecovery {
        card,
        host_key_sha256,
        account,
        actions,
    }))
}

/// The console's name rule for a workspace and an operation: 1-64 of `[a-z0-9._-]`.
fn name(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// The console's endpoint rule: 1-256 bytes of printable ASCII without spaces.
fn endpoint(e: &str) -> bool {
    (1..=MAX_ENDPOINT_LEN).contains(&e.len()) && e.bytes().all(|b| b.is_ascii_graphic())
}

fn session_id(s: &str) -> Result<String, String> {
    DevSessionId::parse_text(s)
        .map(|d| d.to_text())
        .map_err(|_| format!("{s} is not a development session ID (ds_…)"))
}

fn card_id(s: &str) -> Result<String, String> {
    NodeId::parse_text(s)
        .map(|n| n.to_text())
        .map_err(|_| format!("{s} is not a node ID (nd_…)"))
}

fn create(flags: &[(&str, &str)]) -> Result<Create, String> {
    let (mut cards, mut endpoints) = (Vec::new(), Vec::new());
    let (mut workspace, mut operations, mut ttl) = (None, None, None);
    let (mut rc_card, mut rc_host_key, mut rc_account, mut rc_actions) = (None, None, None, None);
    for &(f, v) in flags {
        let once = match f {
            "--card" => {
                let n = NodeId::parse_text(v)
                    .map_err(|_| format!("--card {v} is not a node ID (nd_…)"))?
                    .to_text();
                if cards.contains(&n) {
                    return Err(format!("--card {n} given twice"));
                }
                cards.push(n);
                continue;
            }
            "--endpoint-allow" => {
                if !endpoint(v) {
                    return Err(format!(
                        "--endpoint-allow is 1-{MAX_ENDPOINT_LEN} bytes of printable ASCII without spaces"
                    ));
                }
                endpoints.push(v.to_owned());
                continue;
            }
            "--workspace" => &mut workspace,
            "--operations" => &mut operations,
            "--ttl" => &mut ttl,
            "--ssh-recovery-card" => &mut rc_card,
            "--ssh-recovery-host-key" => &mut rc_host_key,
            "--ssh-recovery-account" => &mut rc_account,
            "--ssh-recovery-actions" => &mut rc_actions,
            _ => {
                return Err(format!(
                    "{f} does not apply to `console dev sessions create`"
                ));
            }
        };
        if once.replace(v).is_some() {
            return Err(format!("{f} given twice"));
        }
    }
    if cards.is_empty() || cards.len() > MAX_CARDS {
        return Err(format!("create needs 1-{MAX_CARDS} --card nd_…"));
    }
    if endpoints.len() > MAX_ENDPOINTS {
        return Err(format!("at most {MAX_ENDPOINTS} --endpoint-allow"));
    }
    let workspace = workspace
        .filter(|w| name(w))
        .ok_or("create needs --workspace <ws>: 1-64 of [a-z0-9._-]")?;
    let operations: Vec<String> = operations
        .ok_or("create needs --operations <a,b,…>")?
        .split(',')
        .map(|o| name(o).then(|| o.to_owned()))
        .collect::<Option<_>>()
        .filter(|o: &Vec<String>| o.len() <= MAX_OPERATIONS)
        .ok_or_else(|| {
            format!("--operations is 1-{MAX_OPERATIONS} comma-separated names of [a-z0-9._-]")
        })?;
    let ttl_s = ttl
        .map(|t| {
            t.bytes()
                .all(|b| b.is_ascii_digit())
                .then(|| t.parse::<u64>().ok())
                .flatten()
                .filter(|s| TTL_S.contains(s))
                .ok_or_else(|| format!("--ttl is {}-{} seconds", TTL_S.start(), TTL_S.end()))
        })
        .transpose()?;
    let ssh_recovery = ssh_recovery(&cards, rc_card, rc_host_key, rc_account, rc_actions)?;
    Ok(Create {
        cards,
        workspace: workspace.to_owned(),
        operations,
        endpoints,
        ttl_s,
        ssh_recovery,
    })
}

/// Parses the words after `console dev sessions`, with the create options in the order given.
///
/// # Errors
/// A usage message.
pub(crate) fn parse(words: &[&str], flags: &[(&str, &str)]) -> Result<DevSessionsCommand, String> {
    if let ["dumps", "capture", ds, nd] = words {
        return dumps_capture(ds, nd, flags);
    }
    if let ["dumps", "fetch", ds, nd, cp] = words {
        return dumps_fetch(ds, nd, cp, flags);
    }
    if let ["profiles", "start", ds, nd] = words {
        return profiles_start(ds, nd, flags);
    }
    if let ["test-clock", "set", ds, nd] = words {
        return test_clock_set(ds, nd, flags);
    }
    if let (Some((f, _)), false) = (flags.first(), words == ["create"]) {
        return Err(if *f == FILE_FLAG {
            format!("{f} belongs to `console dev sessions test-clock set` only")
        } else if *f == INSTALLATION_FLAG {
            format!("{f} belongs to `console dev sessions dumps capture` and `profiles start` only")
        } else if PROFILE_FLAGS.contains(f) {
            format!("{f} belongs to `console dev sessions profiles start` only")
        } else if *f == OUT_FLAG {
            format!("{f} belongs to `console dev sessions dumps fetch` only")
        } else {
            format!("{f} belongs to `console dev sessions create` only")
        });
    }
    Ok(match words {
        ["create"] => DevSessionsCommand::Create(create(flags)?),
        ["list"] => DevSessionsCommand::List,
        ["show", ds] => DevSessionsCommand::Show(session_id(ds)?),
        ["start", ds] => DevSessionsCommand::Start(session_id(ds)?),
        ["stop", ds] => DevSessionsCommand::Stop(session_id(ds)?),
        ["reset", ds] => DevSessionsCommand::Reset(session_id(ds)?),
        ["reseed", ds] => DevSessionsCommand::Reseed(session_id(ds)?),
        ["readiness", ds] => DevSessionsCommand::Readiness(session_id(ds)?),
        ["capabilities", ds, nd] => DevSessionsCommand::Capabilities(session_id(ds)?, card_id(nd)?),
        ["state", ds, nd] => DevSessionsCommand::State(session_id(ds)?, card_id(nd)?),
        ["processes", ds, nd] => DevSessionsCommand::Processes(session_id(ds)?, card_id(nd)?),
        ["dumps", "list", ds, nd] => DevSessionsCommand::DumpsList(session_id(ds)?, card_id(nd)?),
        ["test-clock", "get", ds, nd] => {
            DevSessionsCommand::TestClockGet(session_id(ds)?, card_id(nd)?)
        }
        _ => return Err(USAGE.to_owned()),
    })
}

/// `test-clock set <ds> <nd>` with its one option, `--file <script.json>`, given exactly once. The file is read and
/// checked by [`run`] ([`test_clock_body`]), before any connection.
fn test_clock_set(
    ds: &str,
    nd: &str,
    flags: &[(&str, &str)],
) -> Result<DevSessionsCommand, String> {
    let (ds, nd) = (session_id(ds)?, card_id(nd)?);
    let mut file = None;
    for &(f, v) in flags {
        if f != FILE_FLAG {
            return Err(format!(
                "{f} does not apply to `console dev sessions test-clock set`"
            ));
        }
        if file.replace(v).is_some() {
            return Err(format!("{f} given twice"));
        }
    }
    let v = file.ok_or("test-clock set needs --file <script.json>")?;
    if v.is_empty() {
        return Err("--file is empty".to_owned());
    }
    Ok(DevSessionsCommand::TestClockSet(
        ds,
        nd,
        std::path::PathBuf::from(v),
    ))
}

/// The console's `TestClockView` (`nv-stx-console` `api/dev.rs`): the body of `PUT D/cards/{node_id}/test-clock`.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TestClockScript {
    offset_ms: String,
    uncertainty_ms: u32,
    steps: Vec<TestClockStep>,
}

/// One step of a [`TestClockScript`].
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TestClockStep {
    at_ms: String,
    jump_ms: String,
}

/// A canonical u64 decimal string, the console's form (`"0"`, `"42"`; never `"01"`, `"+1"`, `""` or an overflow).
fn u64_text(s: &str) -> bool {
    digits(s) && s.parse::<u64>().is_ok()
}

/// A canonical i64 decimal string, the console's form (`"0"`, `"-5"`; never `"-0"`, `"+5"`, `"05"` or an overflow).
fn i64_text(s: &str) -> bool {
    digits(s.strip_prefix('-').unwrap_or(s)) && s != "-0" && s.parse::<i64>().is_ok()
}

/// One or more ASCII digits with no leading zero (`"0"` itself is canonical).
fn digits(s: &str) -> bool {
    let canonical = s == "0" || !s.starts_with('0');
    !s.is_empty() && canonical && s.bytes().all(|b| b.is_ascii_digit())
}

/// The body `test-clock set` sends for the file `path`: a regular file of at most [`MAX_TEST_CLOCK_FILE`] bytes holding
/// one script in the console's form, re-serialized from its checked members.
///
/// # Errors
/// Why it is refused (never the file's contents).
pub(crate) fn test_clock_body(path: &std::path::Path) -> Result<String, String> {
    use std::io::Read as _;
    let shown = path.display();
    let f = std::fs::File::open(path).map_err(|e| format!("--file {shown}: {}", e.kind()))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("--file {shown}: {}", e.kind()))?;
    if !meta.is_file() {
        return Err(format!("--file {shown} is not a regular file"));
    }
    let mut bytes = Vec::new();
    f.take(MAX_TEST_CLOCK_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("--file {shown}: {}", e.kind()))?;
    if bytes.len() as u64 > MAX_TEST_CLOCK_FILE {
        return Err(format!(
            "--file {shown} is over {MAX_TEST_CLOCK_FILE} bytes"
        ));
    }
    let form = "one test-clock script {\"offset_ms\": \"<i64>\", \"uncertainty_ms\": <u32>, \"steps\": [{\"at_ms\": \
                \"<u64>\", \"jump_ms\": \"<i64>\"}, …]} with no other member, each 64-bit member a decimal string";
    let script: TestClockScript =
        serde_json::from_slice(&bytes).map_err(|_| format!("--file {shown}: not {form}"))?;
    if !i64_text(&script.offset_ms)
        || !script
            .steps
            .iter()
            .all(|s| u64_text(&s.at_ms) && i64_text(&s.jump_ms))
    {
        return Err(format!(
            "--file {shown}: a 64-bit member is not a canonical decimal string (no sign but a leading -, no leading \
             zero, within its range)"
        ));
    }
    serde_json::to_string(&script).map_err(|_| format!("--file {shown}: not {form}"))
}

/// `dumps capture <ds> <nd>` with its one option, `--installation <in_…>`, given exactly once.
fn dumps_capture(ds: &str, nd: &str, flags: &[(&str, &str)]) -> Result<DevSessionsCommand, String> {
    let (ds, nd) = (session_id(ds)?, card_id(nd)?);
    let mut installation = None;
    for &(f, v) in flags {
        if f != INSTALLATION_FLAG {
            return Err(format!(
                "{f} does not apply to `console dev sessions dumps capture`"
            ));
        }
        if installation.replace(v).is_some() {
            return Err(format!("{f} given twice"));
        }
    }
    let v = installation.ok_or("dumps capture needs --installation <in_…>")?;
    let id = InstallationId::parse_text(v)
        .map_err(|_| format!("--installation {v} is not an installation ID (in_…)"))?;
    Ok(DevSessionsCommand::DumpsCapture(ds, nd, id.to_text()))
}

/// `profiles start <ds> <nd>` with `--installation <in_…>` and `--seconds <1..=5>`, each exactly once, and
/// `--hz <1..=999>` at most once (99 when absent).
fn profiles_start(
    ds: &str,
    nd: &str,
    flags: &[(&str, &str)],
) -> Result<DevSessionsCommand, String> {
    let (ds, nd) = (session_id(ds)?, card_id(nd)?);
    let (mut installation, mut seconds, mut hz) = (None, None, None);
    for &(f, v) in flags {
        let slot = match f {
            INSTALLATION_FLAG => &mut installation,
            "--seconds" => &mut seconds,
            "--hz" => &mut hz,
            _ => {
                return Err(format!(
                    "{f} does not apply to `console dev sessions profiles start`"
                ));
            }
        };
        if slot.replace(v).is_some() {
            return Err(format!("{f} given twice"));
        }
    }
    let v = installation.ok_or("profiles start needs --installation <in_…>")?;
    let id = InstallationId::parse_text(v)
        .map_err(|_| format!("--installation {v} is not an installation ID (in_…)"))?;
    let bounded = |f: &str, v: &str, max: u64| {
        v.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| v.parse::<u64>().ok())
            .flatten()
            .filter(|n| (1..=max).contains(n))
            .ok_or_else(|| format!("{f} is 1-{max}"))
    };
    let seconds = bounded(
        "--seconds",
        seconds.ok_or("profiles start needs --seconds <1..=5>")?,
        5,
    )?;
    let hz = hz.map_or(Ok(99), |v| bounded("--hz", v, 999))?;
    Ok(DevSessionsCommand::ProfilesStart(
        ds,
        nd,
        id.to_text(),
        seconds,
        hz,
    ))
}

/// `dumps fetch <ds> <nd> <cp_…>` with its one option, `--out <file>`, given exactly once, naming no existing path.
fn dumps_fetch(
    ds: &str,
    nd: &str,
    cp: &str,
    flags: &[(&str, &str)],
) -> Result<DevSessionsCommand, String> {
    let (ds, nd) = (session_id(ds)?, card_id(nd)?);
    let cp = CaptureId::parse_text(cp)
        .map_err(|_| format!("{cp} is not a capture ID (cp_…)"))?
        .to_text();
    let mut file = None;
    for &(f, v) in flags {
        if f != OUT_FLAG {
            return Err(format!(
                "{f} does not apply to `console dev sessions dumps fetch`"
            ));
        }
        if file.replace(v).is_some() {
            return Err(format!("{f} given twice"));
        }
    }
    let v = file.ok_or("dumps fetch needs --out <file>")?;
    if v.is_empty() {
        return Err("--out is empty".to_owned());
    }
    let path = std::path::PathBuf::from(v);
    if std::fs::symlink_metadata(&path).is_ok() {
        return Err(format!("--out {v} exists; name a new file"));
    }
    Ok(DevSessionsCommand::DumpsFetch(ds, nd, cp, path))
}

/// One parsed chunk of `dumps fetch`.
struct Chunk {
    offset: u64,
    total: u64,
    data: Vec<u8>,
    sha256: Option<[u8; 32]>,
}

/// The console's `DumpChunkView` JSON, checked: decimal u64s, even lowercase hex, a 64-digit digest or `null`.
fn chunk_of(b: &[u8]) -> Option<Chunk> {
    let v: serde_json::Value = serde_json::from_slice(b).ok()?;
    let num = |k: &str| v.get(k)?.as_str()?.parse::<u64>().ok();
    let hex = |s: &str| -> Option<Vec<u8>> {
        if !s.len().is_multiple_of(2) {
            return None;
        }
        let nib = |c: u8| match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        };
        s.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&[hi, lo]| Some(nib(hi)? << 4 | nib(lo)?))
            .collect()
    };
    let sha256 = match v.get("sha256")? {
        serde_json::Value::Null => None,
        serde_json::Value::String(s) => Some(<[u8; 32]>::try_from(hex(s)?).ok()?),
        _ => return None,
    };
    Some(Chunk {
        offset: num("offset")?,
        total: num("total")?,
        data: hex(v.get("data_hex")?.as_str()?)?,
        sha256,
    })
}

/// `dumps fetch`: chunk by chunk into a new 0600 file, then the whole file checked against the first chunk's size and
/// recorded SHA-256; any failure removes the file.
#[allow(clippy::too_many_arguments)]
fn fetch_core(
    c: &ConsoleRemote,
    (ds, nd, cp): (&str, &str, &str),
    file: &std::path::Path,
    host: &str,
    token: Option<&str>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(file)
    {
        Ok(f) => f,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: --out {}: {e}", file.display());
            return EXIT_USAGE;
        }
    };
    let code = fetch_into(c, (ds, nd, cp), &mut f, host, token, out, err);
    if code != 0 {
        drop(f);
        let _ = std::fs::remove_file(file);
    }
    code
}

fn fetch_into(
    c: &ConsoleRemote,
    (ds, nd, cp): (&str, &str, &str),
    f: &mut std::fs::File,
    host: &str,
    token: Option<&str>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let mut hasher = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    let mut offset: u64 = 0;
    let mut want: Option<(u64, [u8; 32])> = None;
    loop {
        let path = format!(
            "{DEV_SESSIONS_PATH}/{ds}{CARDS_SEGMENT}{nd}{DUMPS_SUFFIX}/{cp}/core?offset={offset}&length={FETCH_CHUNK}"
        );
        let Ok(head) = get_request(&path, host, token, USER_AGENT) else {
            let _ = writeln!(err, "nv-stxctl: {host}: not a valid request");
            return EXIT_USAGE;
        };
        let b = match send(c, &[head.as_bytes()]) {
            Ok((200, b)) => b,
            Ok((status, b)) => return answer(c, host, status, &b, out, err),
            Err(e) => return failed(host, &e, false, err),
        };
        let Some(chunk) = chunk_of(&b) else {
            let _ = writeln!(err, "nv-stxctl: {host}: the console's chunk does not parse");
            return EXIT_INTERNAL;
        };
        if chunk.offset != offset {
            let _ = writeln!(
                err,
                "nv-stxctl: the console answered offset {} for {offset}",
                chunk.offset
            );
            return EXIT_INTEGRITY;
        }
        let (total, sha) = match (want, chunk.sha256) {
            (None, Some(h)) if chunk.total <= MAX_CORE_FILE => (chunk.total, h),
            (Some((t, h)), None) if t == chunk.total => (t, h),
            _ => {
                let _ = writeln!(
                    err,
                    "nv-stxctl: the core's size or recorded digest changed or is out of bounds at offset {offset}"
                );
                return EXIT_INTEGRITY;
            }
        };
        want = Some((total, sha));
        if chunk.data.is_empty() && offset < total {
            let _ = writeln!(
                err,
                "nv-stxctl: the core ended at {offset} of {total} bytes"
            );
            return EXIT_INTEGRITY;
        }
        if let Err(e) = f.write_all(&chunk.data) {
            let _ = writeln!(err, "nv-stxctl: writing the core: {e}");
            return EXIT_INTERNAL;
        }
        hasher.update(&chunk.data);
        offset = offset.saturating_add(u64::try_from(chunk.data.len()).unwrap_or(u64::MAX));
        if offset >= total {
            break;
        }
    }
    let (total, sha) = want.unwrap_or((0, [0; 32]));
    if offset != total || hasher.finish().as_ref() != sha.as_slice() {
        let _ = writeln!(
            err,
            "nv-stxctl: the fetched core ({offset} bytes) does not match the card's record ({total} bytes, sha256 {})",
            hex_of(&sha)
        );
        return EXIT_INTEGRITY;
    }
    if let Err(e) = f.sync_all() {
        let _ = writeln!(err, "nv-stxctl: writing the core: {e}");
        return EXIT_INTERNAL;
    }
    let _ = writeln!(
        out,
        "{{\"capture_id\":\"{cp}\",\"size\":\"{total}\",\"sha256\":\"{}\"}}",
        hex_of(&sha)
    );
    0
}

/// `test-clock set`: the file read and checked ([`test_clock_body`]; exit 2 with no connection), then one
/// `PUT D/cards/{nd}/test-clock` with it; the console's answer exits by its status and problem. A lost answer is 12:
/// the card may have installed the script.
fn set_test_clock(
    c: &ConsoleRemote,
    (ds, nd): (&str, &str),
    file: &std::path::Path,
    host: &str,
    token: Option<&str>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let body = match test_clock_body(file) {
        Ok(b) => b,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return EXIT_USAGE;
        }
    };
    let path = format!("{DEV_SESSIONS_PATH}/{ds}{CARDS_SEGMENT}{nd}{TEST_CLOCK_SUFFIX}");
    let Some(head) = head_for("PUT", &path, host, token, Some(body.len())) else {
        let _ = writeln!(err, "nv-stxctl: {host}: not a valid request");
        return EXIT_USAGE;
    };
    match send(c, &[head.as_bytes(), body.as_bytes()]) {
        Ok((status, b)) => answer(c, host, status, &b, out, err),
        Err(f) => {
            // a lost answer to a write is never "nothing done" (per SEAM-20 INV-ERR-14)
            if f.sent {
                let _ = writeln!(
                    err,
                    "nv-stxctl: the card may have installed the test-clock script: run `console dev sessions \
                     test-clock get` before setting it again"
                );
            }
            failed(host, &f, true, err)
        }
    }
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Runs `d` against the console of `c` (`host` its `host:port`).
pub(crate) fn run(
    c: &ConsoleRemote,
    d: &DevSessionsCommand,
    host: &str,
    token: Option<&str>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    if let DevSessionsCommand::DumpsFetch(ds, nd, cp, file) = d {
        return fetch_core(c, (ds, nd, cp), file, host, token, out, err);
    }
    if let DevSessionsCommand::TestClockSet(ds, nd, file) = d {
        return set_test_clock(c, (ds, nd), file, host, token, out, err);
    }
    let (path, body, lost) = match d {
        // run above
        DevSessionsCommand::DumpsFetch(..) | DevSessionsCommand::TestClockSet(..) => {
            return EXIT_INTERNAL;
        }
        DevSessionsCommand::TestClockGet(ds, nd) => (
            format!("{DEV_SESSIONS_PATH}/{ds}{CARDS_SEGMENT}{nd}{TEST_CLOCK_SUFFIX}"),
            None,
            None,
        ),
        DevSessionsCommand::List => (DEV_SESSIONS_PATH.to_owned(), None, None),
        DevSessionsCommand::Show(ds) => (format!("{DEV_SESSIONS_PATH}/{ds}"), None, None),
        DevSessionsCommand::Readiness(ds) => (
            format!("{DEV_SESSIONS_PATH}/{ds}{READINESS_SUFFIX}"),
            None,
            None,
        ),
        DevSessionsCommand::Capabilities(ds, nd) => (
            format!("{DEV_SESSIONS_PATH}/{ds}{CARDS_SEGMENT}{nd}{CAPABILITIES_SUFFIX}"),
            None,
            None,
        ),
        DevSessionsCommand::State(ds, nd) => (
            format!("{DEV_SESSIONS_PATH}/{ds}{CARDS_SEGMENT}{nd}{STATE_SUFFIX}"),
            None,
            None,
        ),
        DevSessionsCommand::Processes(ds, nd) => (
            format!("{DEV_SESSIONS_PATH}/{ds}{CARDS_SEGMENT}{nd}{PROCESSES_SUFFIX}"),
            None,
            None,
        ),
        DevSessionsCommand::DumpsList(ds, nd) => (
            format!("{DEV_SESSIONS_PATH}/{ds}{CARDS_SEGMENT}{nd}{DUMPS_SUFFIX}"),
            None,
            None,
        ),
        DevSessionsCommand::DumpsCapture(ds, nd, installation) => (
            format!("{DEV_SESSIONS_PATH}/{ds}{CARDS_SEGMENT}{nd}{DUMPS_SUFFIX}"),
            Some(serde_json::json!({ "installation_id": installation }).to_string()),
            Some(
                "the card may have written the dump: run `console dev sessions dumps list` before capturing \
                 another",
            ),
        ),
        DevSessionsCommand::ProfilesStart(ds, nd, installation, seconds, hz) => (
            format!("{DEV_SESSIONS_PATH}/{ds}{CARDS_SEGMENT}{nd}{PROFILES_SUFFIX}"),
            Some(
                serde_json::json!({ "installation_id": installation, "seconds": seconds, "hz": hz })
                    .to_string(),
            ),
            Some(
                "the card may have written the profile: run `console dev sessions dumps list` before taking \
                 another",
            ),
        ),
        DevSessionsCommand::Create(x) => {
            let mut v = serde_json::json!({
                "cards": x.cards,
                "workspace": x.workspace,
                "permitted_operations": x.operations,
                "external_test_endpoints": x.endpoints,
            });
            if let (Some(t), Some(m)) = (x.ttl_s, v.as_object_mut()) {
                m.insert("ttl_s".to_owned(), t.into());
            }
            if let (Some(r), Some(m)) = (&x.ssh_recovery, v.as_object_mut()) {
                let mut scope = serde_json::json!({
                    "host_key_sha256": r.host_key_sha256,
                    "account": r.account,
                    "actions": r.actions,
                });
                if let (Some(c), Some(o)) = (&r.card, scope.as_object_mut()) {
                    o.insert("card".to_owned(), c.clone().into());
                }
                m.insert("ssh_recovery".to_owned(), scope);
            }
            (
                DEV_SESSIONS_PATH.to_owned(),
                Some(v.to_string()),
                Some(
                    "the console may have created the session: run `console dev sessions list` before creating \
                     another",
                ),
            )
        }
        DevSessionsCommand::Start(ds) => (
            format!("{DEV_SESSIONS_PATH}/{ds}{START_SUFFIX}"),
            Some("{}".to_owned()),
            Some(
                "the console may have started the session: run `console dev sessions show` to see",
            ),
        ),
        DevSessionsCommand::Stop(ds) => (
            format!("{DEV_SESSIONS_PATH}/{ds}{STOP_SUFFIX}"),
            Some("{}".to_owned()),
            Some(
                "the console may have stopped the session: run `console dev sessions show` to see",
            ),
        ),
        DevSessionsCommand::Reset(ds) => (
            format!("{DEV_SESSIONS_PATH}/{ds}{RESET_SUFFIX}"),
            Some("{}".to_owned()),
            Some(
                "the console may have recorded a workspace reset: run `console dev sessions show` and read \
                 workspace_generation before resetting again",
            ),
        ),
        DevSessionsCommand::Reseed(ds) => (
            format!("{DEV_SESSIONS_PATH}/{ds}{RESEED_SUFFIX}"),
            Some("{}".to_owned()),
            Some(
                "the console may have recorded a workspace reseed: run `console dev sessions show` and read \
                 workspace_generation before reseeding again",
            ),
        ),
    };
    let head = match &body {
        Some(b) => head_for("POST", &path, host, token, Some(b.len())),
        None => get_request(&path, host, token, USER_AGENT).ok(),
    };
    let Some(head) = head else {
        let _ = writeln!(err, "nv-stxctl: {host}: not a valid request");
        return EXIT_USAGE;
    };
    let parts: Vec<&[u8]> = [Some(head.as_bytes()), body.as_deref().map(str::as_bytes)]
        .into_iter()
        .flatten()
        .collect();
    match send(c, &parts) {
        Ok((status, b)) => answer(c, host, status, &b, out, err),
        Err(f) => {
            // a lost answer to a write is never "nothing done" (per SEAM-20 INV-ERR-14)
            if let (true, Some(what)) = (f.sent, lost) {
                let _ = writeln!(err, "nv-stxctl: {what}");
            }
            failed(host, &f, lost.is_some(), err)
        }
    }
}
