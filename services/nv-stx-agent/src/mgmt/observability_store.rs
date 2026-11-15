//! The node's stored export-sink configuration (S4.22 S1; SEAM-18 §3.29, SEAM-17 §3.12 Observability row): the
//! host-journal record `0x80B0` `ObservabilityConfig` (SEAM-19 §3.20, number assigned by nv-stx, payload owner TEL)
//! and the `PUT /v1/system/observability/config` mutation.
//!
//! - **Record.** The map layer (keys, the 61,440-byte bound, key 3 against key 1, generation at least 1) is
//!   `nv_stx_config::observability_record`; this module adds the rule that key 1 is a document the validate route
//!   accepts for the system scope ([`super::observability::check`]). Golden vectors:
//!   `schemas/formats/fixtures/host-journal/observability-config-record.v1.vectors.txt`, from
//!   `tools/fixture-ref/tel_observability_record_ref.py`.
//! - **Fold.** One configuration per node: every frame has one key, generations strictly increase, the last frame is
//!   the configuration. A frame that does not decode, or a generation that does not increase, leaves the store
//!   unopened (the routes answer `ERR_DEPENDENCY_UNAVAILABLE`): a damaged history is never read as "no configuration".
//! - **Mutation.** One batch: the next generation's `0x80B0` record and its `tel.observability.config_changed` audit
//!   record (SEAM-17 INV-MGT-07, SEAM-18 INV-TEL-02), in force only after its `fdatasync`. The journal's audit tier is
//!   checked by the store before any write, so at `mutation-floor` the change is `TEL_AUDIT_RESERVE_FULL` and nothing
//!   is written. Replays are kept in memory by (principal, `Idempotency-Key`), as the trust PUT keeps them (a restart
//!   forgets them).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use nv_stx_config::observability_record::{self as rec, ObservabilityRecord, RecordError};
use nv_stx_errors::{ErrorCode, err, mgt};
use nv_stx_journal::frame::Frame;
use nv_stx_mgmt_api::meta::Rfc3339Millis;
use nv_stx_mgmt_api::observability::{
    AuditCopy, EXPORT_STATE_BACKING_OFF, EXPORT_STATE_OK, ObservabilityConfigView, ProviderView,
    R2CursorView, SinkConfigView, SinkExportView, UPDATE_OPERATION,
};
use nv_stx_telemetry::export::channel::{self as export_channel, SinkStatus};
use nv_stx_telemetry::export::sink::{Plane, SinkSet};
use nv_stx_types::id::{PrincipalId, RequestId};

use crate::bootstrap_store::Journal;
use crate::journal::fold::{FoldError, FoldKey, FoldOwner};
use crate::journal::store::PersistPhase;

use super::local::Refusal;
use super::observability::{DocRefusal, check, refused};
use super::session::Answer;

pub(crate) use nv_stx_config::observability_record::{PAYLOAD_VERSION, RECORD_TYPE};

/// `action` of `tel.observability.config_changed`: the route's SEAM-17 MGT audit_code 81,
/// `system.observability.config.update` (renumbered from 25, which other operations hold: owner ruling nv-stx3,
/// 11 November 2026; codes 71-80 belong to others; the §3.2 register row is owed).
pub(crate) const ACTION_OBSERVABILITY_CONFIG_UPDATE: u32 = 81;
/// The PUT answers kept for replay (SEAM-17 INV-MGT-10); the oldest is forgotten first.
const REPLAYS: usize = 64;

/// Why a `0x80B0` frame is refused: the map layer's class, or `Document` (key 1 is not a document the system scope
/// accepts).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConfigRecordError {
    /// The map layer refused it.
    Record(RecordError),
    /// Key 1 is not a sink document the validate route accepts.
    Document,
}

impl ConfigRecordError {
    /// The class name the golden vectors use.
    #[cfg(test)]
    pub(crate) fn class(&self) -> &'static str {
        match self {
            ConfigRecordError::Record(e) => e.class(),
            ConfigRecordError::Document => "Document",
        }
    }
}

/// The stored configuration a record holds: its generation and its checked sinks.
pub(crate) struct Stored {
    pub(crate) generation: u64,
    pub(crate) set: SinkSet,
}

/// Decodes a `0x80B0` payload and checks its document, as the start-up fold and compaction read it.
///
/// # Errors
/// [`ConfigRecordError`].
pub(crate) fn decode_config_record(
    bytes: &[u8],
    payload_version: u16,
) -> Result<Stored, ConfigRecordError> {
    let r = rec::decode(bytes, payload_version).map_err(ConfigRecordError::Record)?;
    // SEAM-18 INV-TEL-06: a stored document passed the same check the PUT applies, so an unqualified audit sink can
    // never be read back from the journal as configured
    let set = check(&r.document).map_err(|_| ConfigRecordError::Document)?;
    Ok(Stored {
        generation: r.generation,
        set,
    })
}

/// The configuration `frames` hold (every frame of any type, in seq order): `Ok(None)` when no `0x80B0` frame exists.
///
/// # Errors
/// A static reason: a frame that does not decode, or a generation that is not above the one before it.
fn fold_frames<'a>(
    frames: impl Iterator<Item = &'a Frame>,
) -> Result<Option<Stored>, &'static str> {
    let mut last: Option<Stored> = None;
    for f in frames.filter(|f| f.record_type == RECORD_TYPE) {
        let s = decode_config_record(&f.payload, f.payload_version)
            .map_err(|_| "a 0x80B0 record does not decode")?;
        // SEAM-19 INV-DEP-09: the generation only goes up; a repeat or a decrease is a damaged history, never a fold
        if last.as_ref().is_some_and(|l| s.generation <= l.generation) {
            return Err("a 0x80B0 generation does not increase");
        }
        last = Some(s);
    }
    Ok(last)
}

/// The view of `stored` (generation `"0"` and no sinks when `None`), with `provider` (S4.22 S2a: the CP-006 process's
/// state, read by the route from its supervisor). Never an endpoint (class S3, SEAM-18 §3.2), and never an export
/// report: this is the view a `PUT` answers and replays.
pub(crate) fn view_of(stored: Option<&Stored>, provider: ProviderView) -> ObservabilityConfigView {
    view_with_export(stored, provider, None, None)
}

/// [`view_of`], with each sink's `export` member from `report` (S4.22 S2b-2) when the report is for the stored
/// generation, and (S4.22 S4) each R2 audit sink's `r2` cursor from `cursors` (`"0"` while it has none). `GET` only.
fn view_with_export(
    stored: Option<&Stored>,
    provider: ProviderView,
    report: Option<&ExportReport>,
    cursors: Option<&BTreeMap<String, R2CursorView>>,
) -> ObservabilityConfigView {
    let (generation, mut sinks) = stored_view(stored);
    if let (Some(s), Some(c)) = (stored, cursors) {
        // SEAM-18 INV-TEL-06: only a sink holding an AuditSinkGrant has an R2 cursor
        let r2: Vec<&str> = s.set.audit_grants().map(|g| g.name()).collect();
        for v in sinks.iter_mut().filter(|v| r2.contains(&v.name.as_str())) {
            v.r2 = Some(
                c.get(&v.name)
                    .cloned()
                    .unwrap_or_else(|| super::audit_export::cursor_view(None)),
            );
        }
    }
    // SEAM-18 INV-TEL-36: a report for another generation describes another configuration, so it is not shown
    if let (Some(s), Some(r)) = (stored, report)
        && r.generation == s.generation
    {
        for v in &mut sinks {
            v.export = r.sinks.iter().find(|x| x.name == v.name).map(export_view);
        }
    }
    ObservabilityConfigView {
        generation,
        sinks,
        provider,
    }
}

/// One sink's `export` member from the provider's status (S4.22 S2b-2, S3): counts as decimal strings, times as
/// RFC 3339 (`null` when 0), and a `state` other than `backing_off` shown as `ok` (an empty state is an older provider's).
fn export_view(x: &SinkStatus) -> SinkExportView {
    let at = |ms: u64| {
        (ms > 0)
            .then(|| Rfc3339Millis::from_unix_millis(ms))
            .flatten()
    };
    let backing_off = x.state == export_channel::STATE_BACKING_OFF;
    SinkExportView {
        exported_batches: x.exported_batches.to_string(),
        failed_batches: x.failed_batches.to_string(),
        last_success: at(x.last_success_unix_ms),
        state: if backing_off {
            EXPORT_STATE_BACKING_OFF
        } else {
            EXPORT_STATE_OK
        }
        .to_owned(),
        backlog_bytes: x.backlog_bytes.to_string(),
        // the provider's spool holds only the metrics plane (S4.22 S3)
        dropped: std::collections::BTreeMap::from([(
            Plane::Metrics.as_str().to_owned(),
            x.dropped_batches.to_string(),
        )]),
        next_retry: if backing_off {
            at(x.next_retry_unix_ms)
        } else {
            None
        },
    }
}

/// The stored part of the view: the generation text and the sinks (`"0"` and none when `None`).
fn stored_view(stored: Option<&Stored>) -> (String, Vec<SinkConfigView>) {
    let Some(s) = stored else {
        return ("0".to_owned(), Vec::new());
    };
    let sinks = s
        .set
        .views()
        .map(|v| SinkConfigView {
            name: v.name().to_owned(),
            kind: v.kind().as_str().to_owned(),
            planes: v.planes().iter().map(|p| p.as_str().to_owned()).collect(),
            audit_ack: v.audit_ack().as_str().to_owned(),
            // SEAM-18 INV-TEL-06: acceptance is not qualification evidence (ruling S8)
            audit_copy: v
                .planes()
                .contains(Plane::Audit)
                .then_some(AuditCopy::Unavailable),
            export: None,
            r2: None,
        })
        .collect();
    (s.generation.to_string(), sinks)
}

/// The export provider's last report (S4.22 S2b-2): the generation it applied and its sinks' status, as its
/// `metrics_snapshot` request carried them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ExportReport {
    pub(crate) generation: u64,
    pub(crate) sinks: Vec<SinkStatus>,
}

/// Where the CP-006 supervisor leaves the provider's last [`ExportReport`] and `GET` reads it. Display data only:
/// it never changes the configuration, its revision or a `PUT` answer.
#[derive(Clone, Debug, Default)]
pub(crate) struct ExportStatus(Arc<Mutex<Option<ExportReport>>>);

impl ExportStatus {
    pub(crate) fn set(&self, report: ExportReport) {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(report);
    }

    pub(crate) fn get(&self) -> Option<ExportReport> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

/// One accepted PUT: its key, the body's SHA-256 and its `200` answer (body and entity tag).
struct Replay {
    key: (String, String),
    digest: [u8; 32],
    body: Vec<u8>,
    tag: String,
}

/// The store's state: held across a whole PUT, so the If-Match check and the append are one step.
struct State {
    current: Option<Stored>,
    replays: Vec<Replay>,
}

/// The node's export-sink configuration and the journal it is kept in.
pub(crate) struct ObservabilityHost {
    /// The node's host journal; locked after [`ObservabilityHost::state`], never before.
    journal: Arc<Mutex<dyn Journal>>,
    origin: Instant,
    wall_origin_ms: u64,
    state: Mutex<State>,
}

impl std::fmt::Debug for ObservabilityHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ObservabilityHost").finish_non_exhaustive()
    }
}

fn sha256(b: &[u8]) -> [u8; 32] {
    nv_stx_package::sha256(b)
}

impl ObservabilityHost {
    /// The store over `journal`, folded from its `0x80B0` frames.
    ///
    /// # Errors
    /// A static reason when the journal cannot be read or its `0x80B0` history is damaged.
    pub(crate) fn open(
        journal: Arc<Mutex<dyn Journal>>,
        wall_origin_ms: u64,
    ) -> Result<Self, &'static str> {
        let current = {
            let j = journal.lock().map_err(|_| "the journal lock is poisoned")?;
            fold_frames(j.frames().iter())?
        };
        Ok(Self {
            journal,
            origin: Instant::now(),
            wall_origin_ms,
            state: Mutex::new(State {
                current,
                replays: Vec::new(),
            }),
        })
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        match self.state.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        }
    }

    /// The stored configuration's view, with `provider` and, for the stored generation, the export provider's
    /// `report` (S4.22 S2b-2), and its entity tag (the stored generation only: neither the provider's state nor its
    /// report is part of the revision).
    #[cfg(test)]
    pub(crate) fn view(
        &self,
        provider: ProviderView,
        report: Option<&ExportReport>,
    ) -> (ObservabilityConfigView, String) {
        self.view_with_r2(provider, report, None)
    }

    /// [`Self::view`], with (S4.22 S4) each R2 audit sink's cursor from `cursors`; neither is part of the revision.
    pub(crate) fn view_with_r2(
        &self,
        provider: ProviderView,
        report: Option<&ExportReport>,
        cursors: Option<&BTreeMap<String, R2CursorView>>,
    ) -> (ObservabilityConfigView, String) {
        let st = self.state();
        let g = st.current.as_ref().map_or(0, |c| c.generation);
        (
            view_with_export(st.current.as_ref(), provider, report, cursors),
            format!("\"{g}\""),
        )
    }

    /// The names of the stored configuration's R2 audit sinks (its `AuditSinkGrant`s), in document order (S4.22 S4).
    pub(crate) fn audit_sink_names(&self) -> Vec<String> {
        let st = self.state();
        st.current.as_ref().map_or_else(Vec::new, |c| {
            c.set.audit_grants().map(|g| g.name().to_owned()).collect()
        })
    }

    /// The stored configuration as the export provider's `CONFIG_APPLY` carries it (S4.22 S2b-2): its generation and
    /// its export sinks and (S4.22 S4) its `AuditSinkGrant`s' sinks apart ([`export_channel::encode_config`]). `None`
    /// while nothing is stored.
    pub(crate) fn export_config(&self) -> Option<(u64, Vec<u8>)> {
        let st = self.state();
        st.current
            .as_ref()
            .map(|c| (c.generation, export_channel::encode_config(&c.set)))
    }

    /// `PUT /v1/system/observability/config` after the route's head checks: `principal`'s replace of the configuration
    /// with `body` under `key` and `if_match` (the header's one value, if sent), in this order: a replay of the key; the
    /// revision (428 missing once a configuration exists, 412 stale); the document; then one batch of the next
    /// generation's `0x80B0` record and its audit record. Every refusal journals nothing. The answer's view carries
    /// `provider` as the route read it; a replay answers the first answer's bytes, `provider` included.
    pub(crate) fn update(
        &self,
        principal: PrincipalId,
        key: &str,
        if_match: Option<&str>,
        body: &[u8],
        request: &RequestId,
        provider: ProviderView,
    ) -> Answer {
        let refuse = |c: ErrorCode| Answer::Refused(Refusal::problem(c));
        let digest = sha256(body);
        let idem = (principal.to_text(), key.to_owned());
        // held to the end: the If-Match check and the append are one step for every PUT
        let mut st = self.state();
        // SEAM-17 INV-MGT-10: the same key and body replay the first answer; another body is a conflict
        if let Some(r) = st.replays.iter().find(|r| r.key == idem) {
            if r.digest != digest {
                return refuse(err::ERR_IDEMPOTENCY_KEY_REUSED);
            }
            return Answer::ReplayedTagged(200, r.body.clone(), r.tag.clone());
        }
        let from = st.current.as_ref().map_or(0, |c| c.generation);
        // SEAM-17 INV-MGT-11: once a configuration exists, a replace without If-Match is 428, never applied blind; a
        // stale tag is 412. While none exists the first may omit it or send "0"
        match if_match {
            None if from > 0 => return refuse(err::ERR_PRECONDITION_REQUIRED),
            Some(t) if t != format!("\"{from}\"") => return refuse(err::ERR_REVISION_CONFLICT),
            _ => {}
        }
        let set = match check(body) {
            Ok(s) => s,
            Err(r) => return refused_store(r),
        };
        let Some(to) = from.checked_add(1) else {
            return refuse(err::ERR_INTERNAL);
        };
        let payload = match rec::encode(&ObservabilityRecord {
            document: body.to_vec(),
            generation: to,
        }) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(error = %e, "observability config: no 0x80B0 record");
                return refuse(err::ERR_LIMIT_EXCEEDED);
            }
        };
        let Some(at) =
            super::claim_audit::unix_ns(self.wall_origin_ms.saturating_add(self.now_ms()))
        else {
            return refuse(err::ERR_INTERNAL);
        };
        let counts = (
            u32::try_from(set.len()).unwrap_or(u32::MAX),
            u32::try_from(
                set.views()
                    .filter(|v| v.planes().contains(Plane::Audit))
                    .count(),
            )
            .unwrap_or(u32::MAX),
        );
        {
            let Ok(mut journal) = self.journal.lock() else {
                return refuse(mgt::MGT_LOCAL_PERSIST_FAILED);
            };
            let Some(node) = journal.node_id() else {
                return refuse(err::ERR_INTERNAL);
            };
            // the batch's audit record carries this request's ID (field 12), so an unknown outcome reconciles by it
            let audit = match super::claim_audit::in_request(request, || {
                config_audit_record(node, at, *principal.as_bytes(), (from, to), &digest, counts)
            }) {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!(error = %e, "observability config: no audit record");
                    return refuse(err::ERR_INTERNAL);
                }
            };
            let batch = vec![(RECORD_TYPE, PAYLOAD_VERSION, payload), audit];
            // SEAM-19 INV-DEP-09: one change is one batch, in force only after its fdatasync
            // SEAM-17 INV-MGT-07: the record and its audit record share that batch; no 2xx before it is durable
            // SEAM-18 INV-TEL-02: the store refuses the batch before any write at the audit share's mutation-floor
            if let Err(e) = journal.append_batch(&batch) {
                tracing::warn!(error = %e, "observability config: the 0x80B0 batch was not journalled");
                let code = e.code(PersistPhase::Append);
                // SEAM-20 INV-ERR-13: the batch may be durable; its audit record holds `request`, so that record's
                // presence is the batch's durability
                if code == err::ERR_OUTCOME_UNKNOWN {
                    return Answer::Refused(Refusal::outcome_unknown(
                        super::local::request_reconcile(request),
                    ));
                }
                return refuse(code);
            }
        }
        st.current = Some(Stored {
            generation: to,
            set,
        });
        let tag = format!("\"{to}\"");
        let Ok(b) = serde_json::to_vec(&view_of(st.current.as_ref(), provider)) else {
            // in force and journalled; only the view failed to render
            return refuse(err::ERR_INTERNAL);
        };
        if st.replays.len() >= REPLAYS {
            st.replays.remove(0);
        }
        st.replays.push(Replay {
            key: idem,
            digest,
            body: b.clone(),
            tag: tag.clone(),
        });
        Answer::Tagged(200, b, tag)
    }
}

/// A document refusal as the PUT renders it: the validate route's problem.
fn refused_store(r: DocRefusal) -> Answer {
    refused("observability config", r)
}

/// Lowercase hex.
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The `tel.observability.config_changed` event (S4.22 S1) of `principal` replacing generation `from` with `to` on
/// `node` at `occurred_unix_ns`, the document's SHA-256 `digest` and its `(sinks, audit sinks)` counts; unencoded.
/// Never a sink's name or endpoint.
pub(crate) fn config_event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    principal: [u8; 16],
    (from, to): (u64, u64),
    digest: &[u8; 32],
    (sink_count, audit_sink_count): (u32, u32),
) -> nv_stx_telemetry::audit::proto::AuditEvent {
    use nv_stx_telemetry::audit::proto::{
        self, actor::Actor as ActorForm, audit_details::Details, audit_outcome::Outcome,
        audit_source::Source, mode_stamp::Mode,
    };
    let scope = proto::TelemetryScope {
        kind: proto::ScopeKind::Node as i32,
        node_id: node.to_vec(),
        ..Default::default()
    };
    proto::AuditEvent {
        schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
        event_id: event_id.to_vec(),
        kind_code: nv_stx_telemetry::audit::kinds::TEL_OBSERVABILITY_CONFIG_CHANGED,
        stream: Some(proto::AuditStreamRef {
            scope: Some(scope.clone()),
            stream_kind: proto::StreamKind::J1 as i32,
            partition: vec![],
        }),
        occurred_unix_ns,
        clock: Some(proto::ClockQualityStamp {
            state: proto::ClockState::Unqualified as i32,
            uncertainty_ns: None,
            policy_generation: 0,
        }),
        source: Some(proto::AuditSource {
            source: Some(Source::Live(proto::LiveSource {
                node_id: node.to_vec(),
                service: "agent".into(),
                boot_epoch: 0,
                console_id: Vec::new(),
            })),
        }),
        actor: Some(proto::Actor {
            actor: Some(ActorForm::Principal(proto::PrincipalActor {
                principal_id: principal.to_vec(),
                realm: "local".into(),
                ..Default::default()
            })),
        }),
        target: Some(proto::AuditTarget {
            scope: Some(scope),
            resource_kind: "observability_config".into(),
            resource_id: vec![],
        }),
        action: ACTION_OBSERVABILITY_CONFIG_UPDATE,
        outcome: Some(proto::AuditOutcome {
            outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
        }),
        claim_class: proto::ClaimClass::RuntimeObserved as i32,
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        details: Some(proto::AuditDetails {
            details: Some(Details::TelObservabilityConfigChanged(
                proto::TelObservabilityConfigChanged {
                    common: Some(proto::MgtCommon {
                        origin: proto::MgtOrigin::HttpNode as i32,
                        operation_name: UPDATE_OPERATION.into(),
                        route_registry_version: 1,
                        accepted_async: false,
                    }),
                    from_generation: from,
                    to_generation: to,
                    document_sha256: hex(digest),
                    sink_count,
                    audit_sink_count,
                },
            )),
        }),
        ..Default::default()
    }
}

/// The journal record (`0x0100`, schema version, the exact SEAM-18 bytes) of [`config_event`], under a fresh event ID.
///
/// # Errors
/// [`super::core_audit::CoreAuditError`]: no ID from the CSPRNG, or an event the codec refuses.
fn config_audit_record(
    node: [u8; 16],
    occurred_unix_ns: i64,
    principal: [u8; 16],
    generations: (u64, u64),
    digest: &[u8; 32],
    counts: (u32, u32),
) -> Result<(u16, u16, Vec<u8>), super::core_audit::CoreAuditError> {
    use super::core_audit::CoreAuditError;
    use nv_stx_telemetry::audit::{AuditCodecError, SCHEMA_VERSION, encode};
    let id = nv_stx_types::id::AuditEventId::generate(&mut super::listener::OsEntropy(
        aws_lc_rs::rand::SystemRandom::new(),
    ))
    .map_err(|_| CoreAuditError::Entropy)?;
    let mut ev = config_event(
        *id.as_bytes(),
        node,
        occurred_unix_ns,
        principal,
        generations,
        digest,
        counts,
    );
    super::claim_audit::stamp_request(&mut ev);
    let bytes = encode(&ev).map_err(CoreAuditError::Codec)?;
    let version = u16::try_from(SCHEMA_VERSION)
        .map_err(|_| CoreAuditError::Codec(AuditCodecError::Invalid("schema_version")))?;
    Ok((crate::journal::store::AUDIT_RECORD, version, bytes))
}

/// The `0x80B0` fold owner (S4.22 S1; nv-stx's assignment "folds to the last frame per key"), for every caller of
/// `Store::compact`. Every frame has the one key; a superseded frame is dropped only below the kept frame's generation,
/// and the fold over what is kept must give the configuration the start-up fold gives over everything.
// Store::compact has no service caller yet (owed to the journal wiring, WP-D0-05 S4c-2d, with the other owners)
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) struct ObservabilityConfigFold;

/// A frame's generation, or the owner's refusal.
fn generation_of(f: &Frame) -> Result<u64, FoldError> {
    rec::decode(&f.payload, f.payload_version)
        .map(|r| r.generation)
        .map_err(|_| FoldError::Undecodable("a 0x80B0 record does not decode"))
}

impl FoldOwner for ObservabilityConfigFold {
    fn record_types(&self) -> &'static [u16] {
        &[RECORD_TYPE]
    }

    fn key(&self, f: &Frame) -> Result<Option<FoldKey>, FoldError> {
        // damage is never folded or skipped: a frame that does not decode refuses the compaction
        generation_of(f)?;
        Ok(Some(FoldKey(Vec::new())))
    }

    fn may_drop(&self, superseded: &Frame, kept: &Frame) -> Result<bool, FoldError> {
        Ok(generation_of(superseded)? < generation_of(kept)?)
    }

    fn check(&self, full: &[&Frame], folded: &[&Frame]) -> Result<(), FoldError> {
        let fold = |frames: &[&Frame]| {
            fold_frames(frames.iter().copied())
                .map(|s| s.map(|s| (s.generation, stored_view(Some(&s)))))
                .map_err(FoldError::Refused)
        };
        if fold(full)? != fold(folded)? {
            return Err(FoldError::Refused(
                "the fold would change the stored observability configuration",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    const VECTORS: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../schemas/formats/fixtures/host-journal/observability-config-record.v1.vectors.txt"
    ));

    fn unhex(s: &str) -> Vec<u8> {
        assert!(s.len().is_multiple_of(2), "odd hex length");
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Every vector of the independent reference: each accept vector is reproduced byte for byte and round-trips,
    /// every refuse vector is refused with its class.
    #[test]
    fn the_codec_matches_the_reference_vectors() {
        let (mut accepts, mut classes) = (0, std::collections::BTreeSet::new());
        for line in VECTORS
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
        {
            let f: Vec<&str> = line.split(' ').collect();
            match f[0] {
                "accept" => {
                    let (generation, doc, bytes) =
                        (f[2].parse::<u64>().unwrap(), unhex(f[3]), unhex(f[4]));
                    let s = decode_config_record(&bytes, 1)
                        .unwrap_or_else(|e| panic!("{}: {e:?}", f[1]));
                    assert_eq!(s.generation, generation, "{}", f[1]);
                    let again = rec::encode(&ObservabilityRecord {
                        document: doc.clone(),
                        generation,
                    })
                    .unwrap();
                    assert_eq!(again, bytes, "{}: byte for byte", f[1]);
                    assert_eq!(rec::decode(&again, 1).unwrap().document, doc);
                    accepts += 1;
                }
                "refuse" => {
                    let e = decode_config_record(&unhex(f[3]), 1).err().unwrap();
                    assert_eq!(e.class(), f[2], "{}", f[1]);
                    classes.insert(f[2].to_owned());
                }
                "refuse-version" => {
                    let v = f[2].parse::<u16>().unwrap();
                    let e = decode_config_record(&unhex(f[3]), v).err().unwrap();
                    assert_eq!(e.class(), "UnknownPayloadVersion", "{}", f[1]);
                    classes.insert("UnknownPayloadVersion".to_owned());
                }
                "refuse-fill" => {
                    let mut b = unhex(f[3]);
                    let fill = unhex(f[4])[0];
                    b.extend(std::iter::repeat_n(fill, f[5].parse::<usize>().unwrap()));
                    b.extend(unhex(f[6]));
                    let e = decode_config_record(&b, 1).err().unwrap();
                    assert_eq!(e.class(), f[2], "{}", f[1]);
                    classes.insert(f[2].to_owned());
                }
                other => panic!("unknown vector line {other}"),
            }
        }
        assert!(accepts >= 2, "{accepts} accept vectors");
        for c in [
            "Malformed",
            "UnknownKey",
            "UnknownPayloadVersion",
            "TooLarge",
            "Digest",
            "Rule",
            "Document",
        ] {
            assert!(classes.contains(c), "no {c} refuse vector");
        }
    }

    fn frame(seq: u64, generation: u64, doc: &str) -> Frame {
        Frame {
            seq,
            record_type: RECORD_TYPE,
            payload_version: PAYLOAD_VERSION,
            flags: 0,
            payload: rec::encode(&ObservabilityRecord {
                document: doc.as_bytes().to_vec(),
                generation,
            })
            .unwrap(),
        }
    }

    const EMPTY: &str = r#"{"schema":"nv-stx.telemetry-sinks.v1","sinks":[]}"#;
    const OTEL: &str = r#"{"schema":"nv-stx.telemetry-sinks.v1","sinks":[{"name":"otel","kind":"otlp","endpoint":"https://c.example/v1","planes":["metrics"],"audit_ack":"none"}]}"#;

    /// The start-up fold: the last frame wins; DENY a repeated or lower generation, and a stored unqualified audit
    /// sink, as a damaged history (never "no configuration"); PRESERVE no frame as none.
    #[test]
    fn the_fold_keeps_the_last_generation_and_refuses_a_damaged_history() {
        assert!(fold_frames(std::iter::empty()).unwrap().is_none());
        let (a, b) = (frame(3, 1, EMPTY), frame(7, 2, OTEL));
        let s = fold_frames([&a, &b].into_iter()).unwrap().unwrap();
        assert_eq!(s.generation, 2);
        assert_eq!(stored_view(Some(&s)).1[0].name, "otel");
        let again = frame(9, 2, EMPTY);
        assert!(fold_frames([&a, &b, &again].into_iter()).is_err());
        let lower = frame(9, 1, EMPTY);
        assert!(fold_frames([&b, &lower].into_iter()).is_err());
        let bad = frame(
            9,
            3,
            r#"{"schema":"nv-stx.telemetry-sinks.v1","sinks":[{"name":"otel","kind":"otlp","endpoint":"https://c.example/v1","planes":["audit"],"audit_ack":"none"}]}"#,
        );
        assert!(fold_frames([&a, &bad].into_iter()).is_err());
    }

    /// The fold owner: DENY dropping the last generation's frame or a frame that does not decode; PRESERVE dropping an
    /// older generation and a folded view equal to the full one.
    #[test]
    fn the_fold_owner_keeps_the_configuration() {
        let o = ObservabilityConfigFold;
        assert_eq!(o.record_types(), &[0x80B0]);
        assert!(crate::journal::fold::FOLD_ELIGIBLE.contains(&RECORD_TYPE));
        let (a, b) = (frame(3, 1, EMPTY), frame(7, 2, OTEL));
        assert_eq!(o.key(&a).unwrap(), o.key(&b).unwrap());
        assert!(o.may_drop(&a, &b).unwrap());
        assert!(!o.may_drop(&b, &a).unwrap());
        o.check(&[&a, &b], &[&b]).unwrap();
        assert!(o.check(&[&a, &b], &[&a]).is_err());
        assert!(o.check(&[&a, &b], &[]).is_err());
        let mut broken = frame(9, 3, EMPTY);
        broken.payload.push(0);
        assert!(o.key(&broken).is_err());
    }

    /// The audit event: the registered kind and its details, accepted by the SEAM-18 codec, with no sink name or
    /// endpoint in its bytes.
    #[test]
    fn the_audit_event_encodes_under_its_kind() {
        let ev = config_event(
            [0xa0; 16],
            [0x6e; 16],
            1_762_400_000_000_000_000,
            [0x70; 16],
            (0, 1),
            &sha256(OTEL.as_bytes()),
            (1, 0),
        );
        let bytes = nv_stx_telemetry::audit::encode(&ev).unwrap();
        let back = nv_stx_telemetry::audit::decode(&bytes).unwrap();
        assert_eq!(
            back.event().kind_code,
            nv_stx_telemetry::audit::kinds::TEL_OBSERVABILITY_CONFIG_CHANGED
        );
        assert_eq!(back.event().action, ACTION_OBSERVABILITY_CONFIG_UPDATE);
        let text = String::from_utf8_lossy(&bytes);
        assert!(
            !text.contains("otel") && !text.contains("c.example"),
            "{text}"
        );
        // DENY: the codec refuses a generation that does not go up
        let mut stale = ev.clone();
        if let Some(
            nv_stx_telemetry::audit::proto::audit_details::Details::TelObservabilityConfigChanged(
                d,
            ),
        ) = stale.details.as_mut().and_then(|d| d.details.as_mut())
        {
            d.from_generation = 1;
        }
        assert!(nv_stx_telemetry::audit::encode(&stale).is_err());
    }

    /// The record's ceiling is the route's body bound, so every accepted body fits one record.
    #[test]
    fn the_route_bound_is_the_record_ceiling() {
        assert_eq!(
            nv_stx_mgmt_api::observability::MAX_CONFIG_BYTES,
            rec::MAX_DOCUMENT
        );
    }

    /// S4.22 S4: `GET`'s view carries `r2` on each R2 audit sink only (`"0"` while it has no durable batch, the
    /// journalled cursor once it has one), `audit_copy` stays `unavailable`, and neither the view of a `PUT` nor the
    /// entity tag carries it; the stored set's `AuditSinkGrant`s are the sinks the host serves.
    #[test]
    fn the_get_view_reports_each_r2_sink_cursor() {
        let doc = br#"{"schema":"nv-stx.telemetry-sinks.v1","sinks":[{"name":"siem","kind":"siem","endpoint":"https://siem.example/r2","planes":["audit"],"audit_ack":"durable"},{"name":"otel","kind":"otlp","endpoint":"https://otel.example","planes":["metrics"],"audit_ack":"none"}]}"#;
        let stored = Stored {
            generation: 2,
            set: check(doc).unwrap(),
        };
        let provider = || ProviderView {
            instance: "cp-006".into(),
            state: "running".into(),
        };
        let none = view_with_export(Some(&stored), provider(), None, Some(&BTreeMap::new()));
        let r2 = none.sinks[0].r2.as_ref().unwrap();
        assert_eq!(
            (
                r2.batch_seq.as_str(),
                r2.batch_digest.as_ref(),
                r2.last_success.as_ref()
            ),
            ("0", None, None)
        );
        assert_eq!(none.sinks[0].audit_copy, Some(AuditCopy::Unavailable));
        assert!(none.sinks[1].r2.is_none(), "an otlp sink has no R2 cursor");
        let cursor = super::super::audit_export::cursor_view(Some(
            &nv_stx_config::audit_export_cursor_record::AuditExportCursorRecord {
                sink: "siem".into(),
                stream_kind: 4,
                batch_seq: 5,
                batch_digest: [0xab; 32],
                last_audit_seq: 9,
                last_position: 30,
                acked_unix_ms: 1_762_604_800_000,
            },
        ));
        let at = BTreeMap::from([("siem".to_owned(), cursor)]);
        let v = view_with_export(Some(&stored), provider(), None, Some(&at));
        let text = serde_json::to_string(&v).unwrap();
        assert!(
            text.contains(&format!(
                r#""audit_copy":"unavailable","r2":{{"batch_seq":"5","batch_digest":"{}","last_success":"2025-11-08T12:26:40.000Z"}}"#,
                "ab".repeat(32)
            )),
            "{text}"
        );
        // a PUT's view never carries it
        assert!(
            view_of(Some(&stored), provider())
                .sinks
                .iter()
                .all(|s| s.r2.is_none())
        );
    }
}
