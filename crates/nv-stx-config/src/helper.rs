//! The privileged helper's request and result (SEAM-19 §3.6 queue protocol): what `nv-stx-agent` writes to
//! `/run/nv-stx/helper/queue/<request_id>.json` and `nv-stx-helper drain-queue` reads, and what the helper records in
//! `/run/nv-stx/helper/results/<request_id>.json`.
//!
//! One envelope, one schema string (`nv-stx.helper-request.v1`), the verb as the internally tagged discriminator of
//! `action`, unknown members refused at every level (`schemas/config/helper-request.v1.schema.json`):
//!
//! ```json
//! {"schema": "nv-stx.helper-request.v1", "request_id": "op_…", "node_id": "nd_…", "journal_seq": 7,
//!  "expected_development_epoch": 1,
//!  "action": {"verb": "unit_control", "unit": "nv-stx-provider@cp-023.socket", "op": "start",
//!             "expected_release": "sha256:…"}}
//! ```
//!
//! The verbs are `unit_control` (S1.18 slice 2a) and, development only, `install_debug_tool`, `launch_debugger` and
//! `stop_debugger` (WP-D1-05 task 5); core-update's fields join as another verb of the same envelope. The read is strict: a duplicate key at any depth, an unknown member, a non-canonical ID or digest
//! text, a unit name outside `nv-stx-[a-z0-9@-]+\.(service|socket)`, and a zero `journal_seq` or epoch are refused.
//! Whether a well-formed request is *allowed* is the helper's decision, not this parser's.

use std::fmt;
use std::str::FromStr;

use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::id::{DebugGrantId, NodeId, OperationId};
use serde::Deserialize;

/// The request's `schema` tag: the one schema string of the helper queue.
pub const REQUEST_SCHEMA: &str = "nv-stx.helper-request.v1";

/// The helper's queue directory (SEAM-19 §3.6), root:`nvstx-agent` 0770.
pub const HELPER_QUEUE_DIR: &str = "/run/nv-stx/helper/queue";

/// The helper's results directory, a sibling of the queue (SEAM-19 §3.6 step 2).
pub const HELPER_RESULTS_DIR: &str = "/run/nv-stx/helper/results";

/// The helper's 256-entry completed-ID ring (SEAM-19 §3.6 step 3).
pub const HELPER_DONE_FILE: &str = "/run/nv-stx/helper/done";

/// How many completed request IDs the ring keeps.
pub const DONE_RING_ENTRIES: usize = 256;

/// The largest request file.
pub const MAX_REQUEST_BYTES: u64 = 64 << 10;

/// The largest `instance_token` text.
const MAX_INSTANCE_TOKEN_BYTES: usize = 256;

/// The longest unit name accepted.
const MAX_UNIT_BYTES: usize = 128;

/// The `UnitControl` operations (SEAM-19 §3.6 `UnitOp`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnitOp {
    /// `systemctl start`.
    Start,
    /// `systemctl stop`.
    Stop,
    /// `systemctl restart`.
    Restart,
    /// `systemctl reload`.
    Reload,
    /// `systemctl daemon-reload` after a drop-in change.
    ReloadDropins,
}

impl UnitOp {
    /// The wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
            Self::Reload => "reload",
            Self::ReloadDropins => "reload_dropins",
        }
    }
}

/// A unit name of the nv-stx set: `nv-stx-[a-z0-9@-]+\.(service|socket)` (SEAM-19 §3.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitName(String);

impl UnitName {
    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for UnitName {
    type Err = RequestInvalid;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bad = RequestInvalid("unit is not an nv-stx unit name");
        if s.len() > MAX_UNIT_BYTES {
            return Err(bad);
        }
        let stem = s
            .strip_suffix(".service")
            .or_else(|| s.strip_suffix(".socket"))
            .ok_or(bad)?;
        let rest = stem.strip_prefix("nv-stx-").ok_or(bad)?;
        if rest.is_empty()
            || !rest
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'@' || b == b'-')
        {
            return Err(bad);
        }
        Ok(Self(s.to_owned()))
    }
}

/// The longest `io` name (SEAM-19 §3.6 `DebugIoId`).
const MAX_DEBUG_IO_BYTES: usize = 32;

/// The most PIDs one `stop_debugger` names.
pub const MAX_STOP_PIDS: usize = 16;

/// The FIFO pair's name of a `launch_debugger` (SEAM-19 §3.6 `io`): `[a-z0-9]{1,32}`, chosen by the agent. A local
/// newtype, not a SEAM-02 ID kind (nv-stx-59's ruling (a), 8 November 2026).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DebugIoId(String);

impl DebugIoId {
    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for DebugIoId {
    type Err = RequestInvalid;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.is_empty()
            || s.len() > MAX_DEBUG_IO_BYTES
            || !s
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        {
            return Err(RequestInvalid("io is not [a-z0-9]{1,32}"));
        }
        Ok(Self(s.to_owned()))
    }
}

/// A staged tree of the agent's packages store (`/var/lib/nv-stx/packages/staged/<artifact digest text>/`, SEAM-19
/// §3.6 `StagedDirId`): it is named by the digest of the artifact verified into it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StagedDirId(pub ArtifactDigest);

/// The request's action: `unit_control` (S1.18 slice 2a) and the development-only debugger verbs (WP-D1-05 task 5:
/// `install_debug_tool`, `launch_debugger`, `stop_debugger`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HelperAction {
    /// Start, stop, restart or reload one nv-stx unit.
    UnitControl {
        /// The unit.
        unit: UnitName,
        /// The operation.
        op: UnitOp,
        /// The release the agent expects the unit to run.
        expected_release: ArtifactDigest,
        /// The per-launch supervisor-channel token of a role unit (§3.7); absent for every other unit.
        instance_token: Option<String>,
    },
    /// Development only: copy a staged, verified `debug-tool` artifact into `/var/lib/nv-stx/dev-tools/<digest>/` as
    /// root:root, not writable by group or others (nv-stx-59's rulings (b) and Q2, 8 November 2026).
    InstallDebugTool {
        /// The artifact.
        artifact: ArtifactDigest,
        /// Its staged tree; the helper refuses one that is not the artifact's own.
        staged_dir: StagedDirId,
    },
    /// Development only: start the installed `debug-tool` (`gdbserver`) attached to `target_pid`, its stdio on the
    /// FIFO pair `io` (SEAM-19 §3.6).
    LaunchDebugger {
        /// The installed `debug-tool` artifact.
        debug_tool: ArtifactDigest,
        /// The process to attach to.
        target_pid: u32,
        /// The installed release the target executes from.
        target_build: ArtifactDigest,
        /// The grant (SEAM-02 `0x001E`) that authorizes the attach.
        grant_id: DebugGrantId,
        /// The FIFO pair.
        io: DebugIoId,
    },
    /// Development or disabling only: stop debuggers this helper launched (SEAM-19 §3.6; nv-stx-59's ruling Q3).
    StopDebugger {
        /// Their PIDs: 1 to [`MAX_STOP_PIDS`], unique.
        pids: Vec<u32>,
    },
}

impl HelperAction {
    /// The verb, as the wire names it.
    #[must_use]
    pub const fn verb(&self) -> &'static str {
        match self {
            Self::UnitControl { .. } => "unit_control",
            Self::InstallDebugTool { .. } => "install_debug_tool",
            Self::LaunchDebugger { .. } => "launch_debugger",
            Self::StopDebugger { .. } => "stop_debugger",
        }
    }
}

/// One helper request, read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HelperRequest {
    /// The §3.6 request ID; the queue file is `<request_id>.json`.
    pub request_id: OperationId,
    /// The node the request is for.
    pub node_id: NodeId,
    /// The host-journal record that authorized the action.
    pub journal_seq: u64,
    /// The development epoch the agent expects (OD-DEP-12).
    pub expected_development_epoch: DevelopmentEpoch,
    /// What to do.
    pub action: HelperAction,
}

/// Why a request is refused. The message names the rule, never a value from the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestInvalid(pub &'static str);

impl fmt::Display for RequestInvalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "helper request: {}", self.0)
    }
}

impl std::error::Error for RequestInvalid {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    schema: String,
    request_id: String,
    node_id: String,
    journal_seq: u64,
    expected_development_epoch: u64,
    action: RawAction,
}

#[derive(Deserialize)]
#[serde(tag = "verb", rename_all = "snake_case", deny_unknown_fields)]
enum RawAction {
    UnitControl {
        unit: String,
        op: UnitOp,
        expected_release: String,
        #[serde(default)]
        instance_token: Option<String>,
    },
    InstallDebugTool {
        artifact: String,
        staged_dir: String,
    },
    LaunchDebugger {
        debug_tool: String,
        target_pid: u32,
        target_build: String,
        grant_id: String,
        io: String,
    },
    StopDebugger {
        pids: Vec<u32>,
    },
}

fn text<T: FromStr>(s: &str, rule: &'static str) -> Result<T, RequestInvalid> {
    s.parse().map_err(|_| RequestInvalid(rule))
}

impl HelperRequest {
    /// Reads a request file's bytes.
    ///
    /// # Errors
    /// [`RequestInvalid`] for anything but one well-formed request.
    pub fn parse(bytes: &[u8]) -> Result<Self, RequestInvalid> {
        if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_REQUEST_BYTES) {
            return Err(RequestInvalid("the file is larger than a request can be"));
        }
        let s = std::str::from_utf8(bytes).map_err(|_| RequestInvalid("not UTF-8"))?;
        let v = crate::strict_json::parse(s).map_err(|_| RequestInvalid("not strict JSON"))?;
        let raw: Raw = serde_json::from_value(v)
            .map_err(|_| RequestInvalid("not the helper request shape"))?;
        if raw.schema != REQUEST_SCHEMA {
            return Err(RequestInvalid("unknown schema"));
        }
        if raw.journal_seq == 0 {
            return Err(RequestInvalid("journal_seq 0"));
        }
        let action = match raw.action {
            RawAction::UnitControl {
                unit,
                op,
                expected_release,
                instance_token,
            } => {
                if let Some(t) = &instance_token
                    && (t.is_empty()
                        || t.len() > MAX_INSTANCE_TOKEN_BYTES
                        || !t.bytes().all(|b| b.is_ascii_graphic()))
                {
                    return Err(RequestInvalid("instance_token is not a token"));
                }
                HelperAction::UnitControl {
                    unit: unit.parse()?,
                    op,
                    expected_release: text(
                        &expected_release,
                        "expected_release is not an artifact digest",
                    )?,
                    instance_token,
                }
            }
            RawAction::InstallDebugTool {
                artifact,
                staged_dir,
            } => HelperAction::InstallDebugTool {
                artifact: text(&artifact, "artifact is not an artifact digest")?,
                staged_dir: StagedDirId(text(&staged_dir, "staged_dir is not an artifact digest")?),
            },
            RawAction::LaunchDebugger {
                debug_tool,
                target_pid,
                target_build,
                grant_id,
                io,
            } => {
                // pid 0 is no process and pid 1 is init: never a debug target
                if target_pid <= 1 {
                    return Err(RequestInvalid("target_pid is not a process"));
                }
                HelperAction::LaunchDebugger {
                    debug_tool: text(&debug_tool, "debug_tool is not an artifact digest")?,
                    target_pid,
                    target_build: text(&target_build, "target_build is not an artifact digest")?,
                    grant_id: text(&grant_id, "grant_id is not a debug grant ID")?,
                    io: io.parse()?,
                }
            }
            RawAction::StopDebugger { pids } => {
                let mut sorted = pids.clone();
                sorted.sort_unstable();
                sorted.dedup();
                if pids.is_empty()
                    || pids.len() > MAX_STOP_PIDS
                    || sorted.len() != pids.len()
                    || pids.iter().any(|&p| p <= 1)
                {
                    return Err(RequestInvalid(
                        "pids is not 1 to 16 unique process IDs above 1",
                    ));
                }
                HelperAction::StopDebugger { pids }
            }
        };
        Ok(Self {
            request_id: text(&raw.request_id, "request_id is not an operation ID")?,
            node_id: text(&raw.node_id, "node_id is not a node ID")?,
            journal_seq: raw.journal_seq,
            expected_development_epoch: DevelopmentEpoch::new(raw.expected_development_epoch)
                .ok_or(RequestInvalid("expected_development_epoch is 0"))?,
            action,
        })
    }

    /// The queue file name this request must have: `<request_id>.json`.
    #[must_use]
    pub fn file_name(&self) -> String {
        format!("{}.json", self.request_id)
    }
}

/// What the helper did with a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The action ran and succeeded.
    Executed,
    /// The action was refused or failed; `code` names why.
    Refused,
}

impl Outcome {
    /// The wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Executed => "executed",
            Self::Refused => "refused",
        }
    }
}

/// The result file `results/<request_id>.json`: `{"request_id", "outcome", "code"?, "detail"}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HelperResult {
    /// The request it answers.
    pub request_id: OperationId,
    /// What happened.
    pub outcome: Outcome,
    /// The `DEP_*` code of a refusal; absent on success.
    pub code: Option<String>,
    /// A detail naming the cause, never a value the request supplied beyond its ID.
    pub detail: String,
}

impl HelperResult {
    /// The result's JSON bytes (keys in a fixed order).
    #[must_use]
    pub fn to_json(&self) -> Vec<u8> {
        let mut m = serde_json::Map::new();
        m.insert(
            "request_id".into(),
            serde_json::Value::String(self.request_id.to_string()),
        );
        m.insert(
            "outcome".into(),
            serde_json::Value::String(self.outcome.as_str().into()),
        );
        if let Some(c) = &self.code {
            m.insert("code".into(), serde_json::Value::String(c.clone()));
        }
        m.insert(
            "detail".into(),
            serde_json::Value::String(self.detail.clone()),
        );
        serde_json::Value::Object(m).to_string().into_bytes()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)] // test module; SEAM-01 §3.11
    use super::*;
    use serde_json::json;

    const OP: &str = "op_01h00000000000000000000000";
    const ND: &str = "nd_01h00000000000000000000000";

    fn doc() -> serde_json::Value {
        json!({"schema": REQUEST_SCHEMA, "request_id": OP, "node_id": ND, "journal_seq": 7,
               "expected_development_epoch": 1,
               "action": {"verb": "unit_control", "unit": "nv-stx-provider@cp-023.socket", "op": "start",
                          "expected_release": format!("sha256:{}", "ab".repeat(32))}})
    }

    fn parse(v: &serde_json::Value) -> Result<HelperRequest, RequestInvalid> {
        HelperRequest::parse(&serde_json::to_vec(v).unwrap())
    }

    #[test]
    fn a_well_formed_request_reads() {
        let r = parse(&doc()).unwrap();
        assert_eq!(r.request_id.to_string(), OP);
        assert_eq!(r.journal_seq, 7);
        assert_eq!(r.expected_development_epoch.get(), 1);
        assert_eq!(r.file_name(), format!("{OP}.json"));
        let HelperAction::UnitControl {
            unit,
            op,
            expected_release,
            instance_token,
        } = r.action
        else {
            panic!("not unit_control")
        };
        assert_eq!(unit.as_str(), "nv-stx-provider@cp-023.socket");
        assert_eq!(op, UnitOp::Start);
        assert_eq!(expected_release.0, [0xab; 32]);
        assert_eq!(instance_token, None);
        // every op name reads, and parses to the variant it names
        for (w, o) in [
            ("start", UnitOp::Start),
            ("stop", UnitOp::Stop),
            ("restart", UnitOp::Restart),
            ("reload", UnitOp::Reload),
            ("reload_dropins", UnitOp::ReloadDropins),
        ] {
            let mut d = doc();
            d["action"]["op"] = json!(w);
            let HelperAction::UnitControl { op, .. } = parse(&d).unwrap().action else {
                panic!("{w}")
            };
            assert_eq!((op, op.as_str()), (o, w));
        }
    }

    #[test]
    fn every_other_shape_is_refused() {
        let mut cases: Vec<serde_json::Value> = Vec::new();
        for (k, bad) in [
            ("schema", json!("nv-stx.helper-request.v2")),
            ("schema", json!("nv-stx.helper-result.v1")),
            ("request_id", json!("op_X")),
            ("node_id", json!(OP)),
            ("journal_seq", json!(0)),
            ("expected_development_epoch", json!(0)),
            ("extra", json!(1)),
        ] {
            let mut d = doc();
            d[k] = bad;
            cases.push(d);
        }
        for (k, bad) in [
            ("verb", json!("core_update")),
            ("verb", json!("install_release")),
            ("unit", json!("sshd.service")),
            ("unit", json!("nv-stx-agent.timer")),
            ("unit", json!("nv-stx-Provider@cp-023.socket")),
            ("unit", json!("nv-stx-.socket")),
            ("unit", json!("nv-stx-x/../y.service")),
            ("op", json!("kill")),
            ("expected_release", json!("ab".repeat(32))),
            ("instance_token", json!("")),
            ("skip_check", json!(true)),
        ] {
            let mut d = doc();
            d["action"][k] = bad;
            cases.push(d);
        }
        let mut d = doc();
        d.as_object_mut().unwrap().remove("action");
        cases.push(d);
        for (i, c) in cases.iter().enumerate() {
            assert!(parse(c).is_err(), "case {i} was accepted: {c}");
        }
        // a duplicate key is refused even with equal values
        let dup = format!(
            "{{\"schema\":\"{REQUEST_SCHEMA}\",\"schema\":\"{REQUEST_SCHEMA}\",\"request_id\":\"{OP}\",\"node_id\":\"{ND}\",\
             \"journal_seq\":7,\"expected_development_epoch\":1,\"action\":{{\"verb\":\"unit_control\",\
             \"unit\":\"nv-stx-provider@cp-023.socket\",\"op\":\"start\",\"expected_release\":\"sha256:{}\"}}}}",
            "ab".repeat(32)
        );
        assert!(HelperRequest::parse(dup.as_bytes()).is_err());
        // PRESERVE: the same text without the duplicate reads
        let one = dup.replacen(&format!("\"schema\":\"{REQUEST_SCHEMA}\","), "", 1);
        assert!(HelperRequest::parse(one.as_bytes()).is_ok());
    }

    #[test]
    fn a_result_serialises_with_its_code_only_when_refused() {
        let id: OperationId = OP.parse().unwrap();
        let ok = HelperResult {
            request_id: id,
            outcome: Outcome::Executed,
            code: None,
            detail: "started".into(),
        };
        let v: serde_json::Value = serde_json::from_slice(&ok.to_json()).unwrap();
        assert_eq!(
            v,
            json!({"request_id": OP, "outcome": "executed", "detail": "started"})
        );
        let no = HelperResult {
            outcome: Outcome::Refused,
            code: Some("DEP_HELPER_REFUSED".into()),
            ..ok
        };
        let v: serde_json::Value = serde_json::from_slice(&no.to_json()).unwrap();
        assert_eq!(v["code"], "DEP_HELPER_REFUSED");
        assert_eq!(v["outcome"], "refused");
    }

    const DB: &str = "db_01h00000000000000000000000";

    fn with_action(action: serde_json::Value) -> serde_json::Value {
        let mut d = doc();
        d["action"] = action;
        d
    }

    #[test]
    fn the_debugger_verbs_read_and_every_bad_field_is_refused() {
        let dg = format!("sha256:{}", "cd".repeat(32));
        let rel = format!("sha256:{}", "ef".repeat(32));
        // ALLOW: each verb as SEAM-19 §3.6 writes it
        let r = parse(&with_action(
            json!({"verb": "launch_debugger", "debug_tool": dg, "target_pid": 4242,
            "target_build": rel, "grant_id": DB, "io": "a1b2"}),
        ))
        .unwrap();
        let HelperAction::LaunchDebugger {
            target_pid,
            io,
            grant_id,
            ..
        } = &r.action
        else {
            panic!("{:?}", r.action)
        };
        assert_eq!(
            (*target_pid, io.as_str(), grant_id.to_string().as_str()),
            (4242, "a1b2", DB)
        );
        assert_eq!(r.action.verb(), "launch_debugger");
        let r = parse(&with_action(
            json!({"verb": "stop_debugger", "pids": [77, 78]}),
        ))
        .unwrap();
        assert_eq!(r.action, HelperAction::StopDebugger { pids: vec![77, 78] });
        let r = parse(&with_action(
            json!({"verb": "install_debug_tool", "artifact": dg, "staged_dir": dg}),
        ))
        .unwrap();
        assert_eq!(r.action.verb(), "install_debug_tool");
        // DENY: a bad io, a pid of 0 or 1, a non-digest, a bad grant ID, an unknown member
        let launch = |k: &str, v: serde_json::Value| {
            let mut a = json!({"verb": "launch_debugger", "debug_tool": dg, "target_pid": 4242,
                "target_build": rel, "grant_id": DB, "io": "a1b2"});
            a[k] = v;
            parse(&with_action(a))
        };
        for (k, v) in [
            ("io", json!("")),
            ("io", json!("A1")),
            ("io", json!("a/b")),
            ("io", json!("a".repeat(33))),
            ("target_pid", json!(0)),
            ("target_pid", json!(1)),
            ("target_pid", json!(-5)),
            ("debug_tool", json!("cd".repeat(32))),
            ("target_build", json!("sha256:XY")),
            ("grant_id", json!("op_01h00000000000000000000000")),
            ("socket", json!("/tmp/gdb.sock")),
        ] {
            assert!(launch(k, v.clone()).is_err(), "{k} = {v}");
        }
        // DENY: stop_debugger with no, duplicate, too many or low PIDs
        for pids in [
            json!([]),
            json!([7, 7]),
            json!((2..19).collect::<Vec<u32>>()),
            json!([1]),
        ] {
            assert!(
                parse(&with_action(
                    json!({"verb": "stop_debugger", "pids": pids.clone()})
                ))
                .is_err(),
                "{pids}"
            );
        }
        // DENY: install_debug_tool with a non-digest staged_dir or an extra member
        assert!(
            parse(&with_action(
                json!({"verb": "install_debug_tool", "artifact": dg, "staged_dir": "x"})
            ))
            .is_err()
        );
        assert!(
            parse(&with_action(
                json!({"verb": "install_debug_tool", "artifact": dg, "staged_dir": dg,
            "path": "/tmp"})
            ))
            .is_err()
        );
    }
}
