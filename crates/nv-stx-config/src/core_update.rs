//! The core updater's request (SEAM-19 §3.6 queue protocol, verb `core_update`; §3.18): what `nv-stx-agent` writes to
//! `/run/nv-stx/updater/queue/<request_id>.json` and `nv-stx-helper core-update` reads.
//!
//! It is the §3.6 `HelperRequest` shape restricted to its one core-update action:
//!
//! ```json
//! {"schema": "nv-stx.helper-request.v1", "request_id": "op_…", "node_id": "nd_…", "journal_seq": 7,
//!  "expected_development_epoch": 1,
//!  "action": {"verb": "core_update", "upgrade_id": "op_…", "artifact": "sha256:…", "manifest": "<the manifest>"}}
//! ```
//!
//! `manifest` is the exact manifest the agent verified, as a JSON string: the staged tree holds only the manifest's
//! files, and the updater binds these bytes to `artifact` by digest (`nv_stx_package::core_deb::PinnedCoreManifest`).
//! The read is strict: a duplicate key at any depth, an unknown field, a non-canonical ID or digest text, and a zero
//! `journal_seq` or epoch are refused.

use std::fmt;
use std::str::FromStr;

use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::id::{NodeId, OperationId};
use serde::Deserialize;

/// The request's `schema` tag.
pub const REQUEST_SCHEMA: &str = "nv-stx.helper-request.v1";

/// The updater's queue directory (SEAM-19 §3.6), root:`nvstx-agent` 0770.
pub const UPDATER_QUEUE_DIR: &str = "/run/nv-stx/updater/queue";

/// The largest manifest a request carries: the container's own bound (`nv_stx_package`'s `MAX_MANIFEST_BYTES`).
pub const MAX_MANIFEST_BYTES: usize = 1 << 20;

/// The largest request file: the manifest JSON-escaped (at most 6 bytes per input byte, `\u00XX`) plus the envelope.
pub const MAX_REQUEST_BYTES: u64 = 6_295_552;

/// One core-update request, read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoreUpdateRequest {
    /// The §3.6 request ID; the queue file is `<request_id>.json`.
    pub request_id: OperationId,
    /// The node the request is for (the updater journal's header).
    pub node_id: NodeId,
    /// The host-journal record that authorized the action (the `0x8041` `Started` record).
    pub journal_seq: u64,
    /// The development epoch the agent expects (OD-DEP-12).
    pub expected_development_epoch: DevelopmentEpoch,
    /// The core upgrade's operation ID.
    pub upgrade_id: OperationId,
    /// The verified core artifact.
    pub artifact: ArtifactDigest,
    /// The exact manifest bytes the agent verified under `artifact`.
    pub manifest: Vec<u8>,
}

/// Why a request is refused. The message names the rule, never a value from the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestInvalid(pub &'static str);

impl fmt::Display for RequestInvalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "core-update request: {}", self.0)
    }
}

impl std::error::Error for RequestInvalid {}

/// `helper-request.v1` action verbs that are retired and never reused. An older peer may still queue one, so it gets
/// its own refusal ([`RequestInvalid::is_retired_verb`]), which the helper answers `ERR_UNSUPPORTED`, never the
/// generic shape refusal.
///
/// `launch_debugger`: retired by operator ruling q78; never reuse.
pub const RETIRED_VERBS: [&str; 1] = ["launch_debugger"];

/// The rule a request naming a [`RETIRED_VERBS`] verb is refused with.
const RETIRED_VERB_RULE: &str = "a retired helper verb";

impl RequestInvalid {
    /// Whether the request named a retired verb ([`RETIRED_VERBS`]).
    pub fn is_retired_verb(&self) -> bool {
        self.0 == RETIRED_VERB_RULE
    }
}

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
    CoreUpdate {
        upgrade_id: String,
        artifact: String,
        manifest: String,
    },
}

fn text<T: FromStr>(s: &str, rule: &'static str) -> Result<T, RequestInvalid> {
    s.parse().map_err(|_| RequestInvalid(rule))
}

impl CoreUpdateRequest {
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
        if v.get("action")
            .and_then(|a| a.get("verb"))
            .and_then(serde_json::Value::as_str)
            .is_some_and(|verb| RETIRED_VERBS.contains(&verb))
        {
            return Err(RequestInvalid(RETIRED_VERB_RULE));
        }
        let raw: Raw = serde_json::from_value(v)
            .map_err(|_| RequestInvalid("not the core_update request shape"))?;
        if raw.schema != REQUEST_SCHEMA {
            return Err(RequestInvalid("unknown schema"));
        }
        if raw.journal_seq == 0 {
            return Err(RequestInvalid("journal_seq 0"));
        }
        let RawAction::CoreUpdate {
            upgrade_id,
            artifact,
            manifest,
        } = raw.action;
        if manifest.len() > MAX_MANIFEST_BYTES {
            return Err(RequestInvalid(
                "the manifest is larger than the container allows",
            ));
        }
        Ok(Self {
            request_id: text(&raw.request_id, "request_id is not an operation ID")?,
            node_id: text(&raw.node_id, "node_id is not a node ID")?,
            journal_seq: raw.journal_seq,
            expected_development_epoch: text(
                &raw.expected_development_epoch.to_string(),
                "expected_development_epoch is 0",
            )?,
            upgrade_id: text(&upgrade_id, "upgrade_id is not an operation ID")?,
            artifact: text(&artifact, "artifact is not an artifact digest")?,
            manifest: manifest.into_bytes(),
        })
    }

    /// The queue file name this request must have: `<request_id>.json`.
    pub fn file_name(&self) -> String {
        format!("{}.json", self.request_id)
    }

    /// The request's bytes as the agent writes them: the module doc's shape, which [`CoreUpdateRequest::parse`] reads
    /// back to the same request.
    ///
    /// # Errors
    /// [`RequestInvalid`] when the manifest is not UTF-8 or larger than the container allows, or `journal_seq` is 0.
    pub fn to_bytes(&self) -> Result<Vec<u8>, RequestInvalid> {
        if self.manifest.len() > MAX_MANIFEST_BYTES {
            return Err(RequestInvalid(
                "the manifest is larger than the container allows",
            ));
        }
        if self.journal_seq == 0 {
            return Err(RequestInvalid("journal_seq 0"));
        }
        let manifest = std::str::from_utf8(&self.manifest)
            .map_err(|_| RequestInvalid("the manifest is not UTF-8"))?;
        let v = serde_json::json!({
            "schema": REQUEST_SCHEMA,
            "request_id": self.request_id.to_text(),
            "node_id": self.node_id.to_text(),
            "journal_seq": self.journal_seq,
            "expected_development_epoch": self.expected_development_epoch.get(),
            "action": {"verb": "core_update", "upgrade_id": self.upgrade_id.to_text(),
                       "artifact": self.artifact.to_string(), "manifest": manifest},
        });
        serde_json::to_vec(&v).map_err(|_| RequestInvalid("the request does not encode"))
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
               "action": {"verb": "core_update", "upgrade_id": OP,
                          "artifact": format!("sha256:{}", "ab".repeat(32)), "manifest": "{\"a\":1}"}})
    }

    fn parse(v: &serde_json::Value) -> Result<CoreUpdateRequest, RequestInvalid> {
        CoreUpdateRequest::parse(&serde_json::to_vec(v).unwrap())
    }

    #[test]
    fn a_well_formed_request_reads() {
        let r = parse(&doc()).unwrap();
        assert_eq!(r.request_id.to_string(), OP);
        assert_eq!(r.journal_seq, 7);
        assert_eq!(r.manifest, b"{\"a\":1}");
        assert_eq!(
            r.artifact.to_string(),
            format!("sha256:{}", "ab".repeat(32))
        );
        assert_eq!(r.file_name(), format!("{OP}.json"));
    }

    #[test]
    fn every_other_shape_is_refused() {
        let mut cases: Vec<serde_json::Value> = Vec::new();
        for (k, bad) in [
            ("schema", json!("nv-stx.helper-request.v2")),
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
            ("verb", json!("install_release")),
            ("artifact", json!("ab".repeat(32))),
            ("upgrade_id", json!("")),
            ("skip_check", json!(true)),
        ] {
            let mut d = doc();
            d["action"][k] = bad;
            cases.push(d);
        }
        let mut d = doc();
        d.as_object_mut().unwrap().remove("journal_seq");
        cases.push(d);
        for d in cases {
            assert!(parse(&d).is_err(), "{d}");
        }
        // a duplicate key, which serde_json alone would read as the last one
        let dup = serde_json::to_string(&doc()).unwrap().replacen(
            "\"journal_seq\":7",
            "\"journal_seq\":7,\"journal_seq\":8",
            1,
        );
        assert!(CoreUpdateRequest::parse(dup.as_bytes()).is_err());
        assert!(CoreUpdateRequest::parse(b"\xff").is_err());
    }

    #[test]
    fn a_written_request_reads_back_as_itself() {
        let r = parse(&doc()).unwrap();
        let bytes = r.to_bytes().unwrap();
        assert_eq!(CoreUpdateRequest::parse(&bytes).unwrap(), r);
        let mut bad = r.clone();
        bad.manifest = vec![0xff];
        assert!(
            bad.to_bytes().is_err(),
            "a manifest that is not UTF-8 is never written"
        );
    }
}
