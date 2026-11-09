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
//! This slice (S1.18 slice 2a) carries the `unit_control` verb only; core-update's fields join as another verb of the
//! same envelope. The read is strict: a duplicate key at any depth, an unknown member, a non-canonical ID or digest
//! text, a unit name outside `nv-stx-[a-z0-9@-]+\.(service|socket)`, and a zero `journal_seq` or epoch are refused.
//! Whether a well-formed request is *allowed* is the helper's decision, not this parser's.

use std::fmt;
use std::str::FromStr;

use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::id::{NodeId, OperationId};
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

/// The request's action. Only `unit_control` in this slice.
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
}

impl HelperAction {
    /// The verb, as the wire names it.
    #[must_use]
    pub const fn verb(&self) -> &'static str {
        match self {
            Self::UnitControl { .. } => "unit_control",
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

    /// The request's JSON bytes, as [`HelperRequest::parse`] reads them (keys in a fixed order; no `instance_token`
    /// member when absent).
    #[must_use]
    pub fn to_json(&self) -> Vec<u8> {
        use serde_json::Value;
        let HelperAction::UnitControl {
            unit,
            op,
            expected_release,
            instance_token,
        } = &self.action;
        let mut action = serde_json::Map::new();
        action.insert("verb".into(), Value::String("unit_control".into()));
        action.insert("unit".into(), Value::String(unit.as_str().into()));
        action.insert("op".into(), Value::String(op.as_str().into()));
        action.insert(
            "expected_release".into(),
            Value::String(expected_release.to_string()),
        );
        if let Some(t) = instance_token {
            action.insert("instance_token".into(), Value::String(t.clone()));
        }
        let mut m = serde_json::Map::new();
        m.insert("schema".into(), Value::String(REQUEST_SCHEMA.into()));
        m.insert(
            "request_id".into(),
            Value::String(self.request_id.to_string()),
        );
        m.insert("node_id".into(), Value::String(self.node_id.to_string()));
        m.insert("journal_seq".into(), Value::from(self.journal_seq));
        m.insert(
            "expected_development_epoch".into(),
            Value::from(self.expected_development_epoch.get()),
        );
        m.insert("action".into(), Value::Object(action));
        Value::Object(m).to_string().into_bytes()
    }
}

/// Puts `req` in the helper queue `queue` (SEAM-19 §3.6 step 1, after the caller persisted the authorizing journal
/// record): `<request_id>.json.tmp` created new with mode 0600, written and `fsync`ed, renamed to `<request_id>.json`,
/// then the directory `fsync`ed. The helper's `nv-stx-helper.path` fires on the rename; a `.json.tmp` is never taken.
///
/// # Errors
/// The I/O error. A failed write, `fsync` or rename removes the `.json.tmp` before returning.
pub fn enqueue(queue: &std::path::Path, req: &HelperRequest) -> std::io::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let name = req.file_name();
    let tmp = queue.join(format!("{name}.tmp"));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let placed = f
        .write_all(&req.to_json())
        .and_then(|()| f.sync_all())
        .and_then(|()| {
            drop(f);
            std::fs::rename(&tmp, queue.join(&name))
        });
    if let Err(e) = placed {
        // nv-stx4's SEAM-19 condition on #1808: a stray `.json.tmp` would keep `DirectoryNotEmpty=` firing the
        // helper until the path unit's start limit stops it serving every request, so it is removed on any failure
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    std::fs::File::open(queue)?.sync_all()
}

/// The `outcome`, `code` and `detail` of a result file's bytes (`HelperResult::to_json`'s form), or `None` for
/// anything else.
#[must_use]
pub fn read_result(bytes: &[u8]) -> Option<(Outcome, Option<String>, String)> {
    let v: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let outcome = match v.get("outcome")?.as_str()? {
        "executed" => Outcome::Executed,
        "refused" => Outcome::Refused,
        _ => return None,
    };
    let code = v.get("code").and_then(|c| c.as_str()).map(str::to_owned);
    let detail = v.get("detail")?.as_str()?.to_owned();
    Some((outcome, code, detail))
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

    /// nv-stx4's SEAM-19 condition on #1808: `enqueue` places exactly `<id>.json`, 0600; when the request cannot be
    /// placed (here the rename fails, `<id>.json` being a directory) it errors and leaves no `.json.tmp` behind.
    #[test]
    fn enqueue_places_the_request_or_leaves_no_tmp() {
        use std::os::unix::fs::PermissionsExt as _;
        let r = parse(&doc()).unwrap();
        let dir = std::env::temp_dir().join(format!("nvstx-enqueue-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let names = || -> Vec<String> {
            let mut v: Vec<String> = std::fs::read_dir(&dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            v.sort();
            v
        };
        enqueue(&dir, &r).unwrap();
        assert_eq!(names(), [r.file_name()]);
        let m = std::fs::metadata(dir.join(r.file_name())).unwrap();
        assert_eq!(m.permissions().mode() & 0o7777, 0o600);
        assert_eq!(std::fs::read(dir.join(r.file_name())).unwrap(), r.to_json());
        std::fs::remove_file(dir.join(r.file_name())).unwrap();
        std::fs::create_dir(dir.join(r.file_name())).unwrap();
        assert!(enqueue(&dir, &r).is_err());
        assert_eq!(names(), [r.file_name()]);
        assert!(dir.join(r.file_name()).is_dir());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// WP-D3-07 slice 4d: what the agent writes is what the helper reads, byte for byte after a round trip, and the
    /// result reader reads what the helper writes.
    #[test]
    fn to_json_round_trips_through_parse_and_results_read_back() {
        let r = parse(&doc()).unwrap();
        let again = HelperRequest::parse(&r.to_json()).unwrap();
        assert_eq!(again, r);
        assert_eq!(again.to_json(), r.to_json());
        let res = HelperResult {
            request_id: r.request_id,
            outcome: Outcome::Refused,
            code: Some("DEP_HELPER_REFUSED".into()),
            detail: "why".into(),
        };
        assert_eq!(
            read_result(&res.to_json()),
            Some((
                Outcome::Refused,
                Some("DEP_HELPER_REFUSED".into()),
                "why".into()
            ))
        );
        assert_eq!(read_result(br#"{"outcome":"maybe","detail":""}"#), None);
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
        } = r.action;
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
            let HelperAction::UnitControl { op, .. } = parse(&d).unwrap().action;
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
}
