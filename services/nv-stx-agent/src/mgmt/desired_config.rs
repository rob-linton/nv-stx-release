//! The node's applied desired configuration (SEAM-17 §3.22; S1.6 part 3): `POST /v1/system/config/apply`
//! (`system.config.apply`), the host-journal record `0x8081` `NodeDesiredConfig` (SEAM-19 §3.20, payload owner
//! SEAM-17), and the role configuration file the agent writes from it before it launches a role.
//!
//! SEAM-17 §3.22 interim (owner ruling nv-stx3, 14 November 2026): apply slice 1 accepts only the `services` section;
//! every other §3.22 section is refused with `ERR_FEATURE_PLANNED` naming it, never a silent no-op. The document's
//! rules are `nv_stx_config::desired_config::check_document`.
//!
//! - **Fold.** One desired document per node: every `0x8081` frame has one key, generations strictly increase, the last
//!   frame is the document, and its key 1 must be a document the route accepts, in its canonical bytes. A frame that
//!   does not decode, or a generation that does not increase, leaves the store unopened, and `GET /v1/system/config`,
//!   its export and the apply answer `ERR_DEPENDENCY_UNAVAILABLE`: a damaged history is never read as generation `"0"`
//!   (SEAM-17 INV-MGT-04).
//! - **Mutation** ([`DesiredConfigHost::apply`]). In this order: a replay of the (principal, `Idempotency-Key`); the
//!   revision (`If-Match` is required, `"<generation>"`, `"0"` before the first apply: 428 missing, 412 stale); the
//!   document; then one batch of the next generation's `0x8081` record (issuer `NodeAdmin(<session principal>)`) and its
//!   `mgt.config.applied` audit record (action 97), in force only after its `fdatasync`. Every refusal journals nothing.
//!   Replays are kept in memory, as the observability PUT keeps them (a restart forgets them).
//! - **Validate** ([`DesiredConfigHost::validate`], S1.6 task 5). `POST /v1/system/config/validate` runs apply's
//!   document check on the candidate and answers the current generation and the candidate's redacted diff against the
//!   applied document (field paths and change kinds, never a value); a refusal is apply's. It reads the state only.
//! - **Launch** ([`RoleConfig::install`]). Before a role's launch the agent renders the role's `services` entry with
//!   `nv_stx_config::effective::render` and installs it with `nv_stx_runtime::effective_file::install` (0440, the
//!   directory's setgid group) as `services/<role>/effective-<gen>.json` and `current.json`. No entry: one warn and the
//!   launch proceeds as before. Any failure: the role is not launched (it must never start on a configuration it was not
//!   given).
//! - **Relaunch on apply** (CP-001 / S4.23 T2 (b) P2; XO rulings, 23 Nov 2026; q134: one user step, no operator
//!   restart). Inside the apply, under its state lock, the SHA-256 of storage's values in their canonical bytes before
//!   and after the new document is compared ([`storage_values_digest`]; an absent storage entry is a value of its own,
//!   so adding or removing the entry is a change). Only once the batch is durable, the state is updated and the state
//!   lock released, a change is told to the attached storage relauncher ([`DesiredConfigHost::set_storage_relauncher`],
//!   attached by the storage launcher once its start returned, `super::storage_launch`), which only queues the relaunch
//!   on its own thread: the apply's answer never waits for it, and the answer document has no field for it (logged).
//!   Unchanged storage values tell nothing.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use nv_stx_config::desired_config::{
    self as rec, DesiredDocument, DesiredRecord, DocumentError, PAYLOAD_VERSION, RECORD_TYPE,
};
use nv_stx_errors::{ErrorCode, err, mgt};
use nv_stx_journal::frame::Frame;
use nv_stx_mgmt_api::config::{
    APPLY_OPERATION, ChangeKind, ConfigApplied, ConfigChange, ConfigValidation,
    DesiredDocumentView, DesiredGeneration, MAX_CHANGES, ServiceDesiredView,
};
use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::id::{PrincipalId, RequestId};

use crate::bootstrap_store::Journal;
use crate::journal::fold::{FoldError, FoldKey, FoldOwner};
use crate::journal::store::PersistPhase;

use super::local::Refusal;
use super::session::Answer;

/// `action` of `mgt.config.applied`: the route's SEAM-17 MGT audit_code 97, `system.config.apply`.
pub(crate) const ACTION_CONFIG_APPLY: u32 = 97;
/// The apply answers kept for replay (SEAM-17 INV-MGT-10); the oldest is forgotten first.
const REPLAYS: usize = 64;
/// The provenance every top-level key of an applied `values` object gets in the role's file.
pub(crate) const PROVENANCE_DESIRED: &str = "desired";
/// The provenance of a key the agent derives itself (CP-012 PR 3, the SEAM-19 owner's ruling P3: storage's
/// `ec_provider` from the release's pinned native-dependency); the relaunch digests skip it (condition 4).
pub(crate) const PROVENANCE_AGENT: &str = "agent";
/// Storage's `[ec_provider]` key (nv-stx-storage `EC_PROVIDER_KEY`), the one key the agent provides today.
pub(crate) const EC_PROVIDER_KEY: &str = "ec_provider";

/// The applied document: its generation and the checked document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Applied {
    pub(crate) generation: u64,
    pub(crate) document: DesiredDocument,
}

/// Decodes a `0x8081` payload and checks its document, as the start-up fold and compaction read it.
fn decode_frame(f: &Frame) -> Result<Applied, &'static str> {
    let r = rec::decode(&f.payload, f.payload_version)
        .map_err(|_| "a 0x8081 record does not decode")?;
    // the stored document passed the route's check, in its canonical bytes: anything else is damage
    let document = rec::check_document(&r.document)
        .map_err(|_| "a 0x8081 document is not one apply accepts")?;
    if document.canonical != r.document {
        return Err("a 0x8081 document is not in its canonical bytes");
    }
    Ok(Applied {
        generation: r.generation,
        document,
    })
}

/// The document `frames` hold (every frame of any type, in seq order): `Ok(None)` when no `0x8081` frame exists.
fn fold_frames<'a>(
    frames: impl Iterator<Item = &'a Frame>,
) -> Result<Option<Applied>, &'static str> {
    let mut last: Option<Applied> = None;
    for f in frames.filter(|f| f.record_type == RECORD_TYPE) {
        let a = decode_frame(f)?;
        // SEAM-19 INV-DEP-09: the generation only goes up; a repeat or a decrease is a damaged history
        if last.as_ref().is_some_and(|l| a.generation <= l.generation) {
            return Err("a 0x8081 generation does not increase");
        }
        last = Some(a);
    }
    Ok(last)
}

/// The applied generation `frames` hold, folded as the store's start-up fold does: the one `GET /v1/system/config`
/// serves ([`NO_DESIRED_GENERATION`](nv_stx_mgmt_api::config::NO_DESIRED_GENERATION), 0, while none is applied). The
/// core-upgrade plan's node-side config generation (`upgrade::sources`, row 26r3 attempt 5).
///
/// # Errors
/// A static reason when the `0x8081` history is damaged.
pub(crate) fn applied_generation(frames: &[Frame]) -> Result<u64, &'static str> {
    Ok(fold_frames(frames.iter())?
        .map_or(nv_stx_mgmt_api::config::NO_DESIRED_GENERATION.get(), |a| {
            a.generation
        }))
}

/// The applied document `frames` hold, folded as the store's start-up fold does; `Ok(None)` while none is applied. The
/// TPR first-install inference reads storage's `metadata.pd_endpoints` from it (`super::package::meta_first`).
///
/// # Errors
/// A static reason when the `0x8081` history is damaged.
pub(crate) fn applied_document(frames: &[Frame]) -> Result<Option<Applied>, &'static str> {
    fold_frames(frames.iter())
}

/// The wire view of a checked document.
pub(crate) fn document_view(d: &DesiredDocument) -> DesiredDocumentView {
    DesiredDocumentView {
        services: d
            .services
            .iter()
            .map(|s| ServiceDesiredView {
                service: s.service.clone(),
                values: s.values.clone(),
            })
            .collect(),
    }
}

/// One accepted apply: its key, the body's SHA-256 and its `200` answer (body and entity tag).
struct Replay {
    key: (String, String),
    digest: [u8; 32],
    body: Vec<u8>,
    tag: String,
}

struct State {
    current: Option<Applied>,
    replays: Vec<Replay>,
}

/// The role whose values an apply compares to relaunch it (module doc, "Relaunch on apply").
pub(crate) const STORAGE: &str = "storage";

/// The SHA-256 of `role`'s values in `d` in their canonical bytes (`nv_stx_config::effective::canonical`, the subset
/// the document check already admitted), `None` when `d` is `None` or has no entry for `role`: an absent entry is a
/// value of its own (module doc, "Relaunch on apply").
pub(crate) fn storage_values_digest(d: Option<&DesiredDocument>, role: &str) -> Option<[u8; 32]> {
    let values = d?.values_for(role)?;
    let v = serde_json::Value::Object(values.clone());
    // the checked document's values are inside the canonical subset; were they not, the plain bytes still differ
    // whenever the values do, so a change is never missed
    let bytes = nv_stx_config::effective::canonical(&v)
        .or_else(|_| serde_json::to_vec(&v))
        .unwrap_or_default();
    Some(rec::sha256(&bytes))
}

/// Told when an apply changed storage's values (module doc, "Relaunch on apply"), off the apply's state lock. It must
/// not block on the helper: it only queues the relaunch.
pub(crate) trait StorageValuesChanged: Send + Sync {
    /// The applied document of `desired_generation` changed storage's values.
    fn storage_values_changed(self: Arc<Self>, desired_generation: u64);
}

/// The node's applied desired document and the journal it is kept in.
pub(crate) struct DesiredConfigHost {
    /// The node's host journal; locked after [`DesiredConfigHost::state`], never before.
    journal: Arc<Mutex<dyn Journal>>,
    origin: Instant,
    wall_origin_ms: u64,
    state: Mutex<State>,
    /// The storage relauncher, attached late and held weakly (the launcher holds this store through its `RoleConfig`).
    relauncher: Mutex<Option<std::sync::Weak<dyn StorageValuesChanged>>>,
}

impl std::fmt::Debug for DesiredConfigHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DesiredConfigHost").finish_non_exhaustive()
    }
}

impl DesiredConfigHost {
    /// The store over `journal`, folded from its `0x8081` frames.
    ///
    /// # Errors
    /// A static reason when the journal cannot be read or its `0x8081` history is damaged.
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
            relauncher: Mutex::new(None),
        })
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// The agent's wall clock, in Unix milliseconds (the store's origin plus the monotonic time since it opened).
    pub(crate) fn wall_now_ms(&self) -> u64 {
        self.wall_origin_ms.saturating_add(self.now_ms())
    }

    /// Attaches the storage relauncher (module doc, "Relaunch on apply"): from then on, an apply that changes storage's
    /// values tells it. Before, a change only takes effect at storage's next launch, as before CP-001 P2.
    pub(crate) fn set_storage_relauncher(
        &self,
        relauncher: std::sync::Weak<dyn StorageValuesChanged>,
    ) {
        *self
            .relauncher
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(relauncher);
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        match self.state.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        }
    }

    /// The applied document, `None` while none has been applied.
    pub(crate) fn current(&self) -> Option<Applied> {
        self.state().current.clone()
    }

    /// The generation and document view `GET /v1/system/config` and the export answer (generation 0 and `None` while
    /// none has been applied).
    pub(crate) fn view(&self) -> (DesiredGeneration, Option<DesiredDocumentView>) {
        let st = self.state();
        match st.current.as_ref() {
            Some(a) => (
                DesiredGeneration::new(a.generation),
                Some(document_view(&a.document)),
            ),
            None => (nv_stx_mgmt_api::config::NO_DESIRED_GENERATION, None),
        }
    }

    /// `POST /v1/system/config/apply` after the route's head checks (module doc, "Mutation"); then, off the state lock,
    /// a change of storage's values is told to the attached relauncher (module doc, "Relaunch on apply").
    pub(crate) fn apply(
        &self,
        principal: PrincipalId,
        key: &str,
        if_match: Option<&str>,
        body: &[u8],
        request: &RequestId,
    ) -> Answer {
        let mut storage_changed = None;
        let answer = self.apply_locked(
            principal,
            key,
            if_match,
            body,
            request,
            &mut storage_changed,
        );
        // the state lock is released: the relauncher only queues, so the answer never waits for the relaunch
        if let Some(generation) = storage_changed {
            let attached = self
                .relauncher
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
                .and_then(std::sync::Weak::upgrade);
            match attached {
                Some(r) => {
                    tracing::info!(
                        f.generation = generation,
                        operation = APPLY_OPERATION,
                        "config apply: storage's values changed; a storage relaunch is pending (not in the answer)"
                    );
                    r.storage_values_changed(generation);
                }
                None => tracing::info!(
                    f.generation = generation,
                    operation = APPLY_OPERATION,
                    "config apply: storage's values changed; no storage relauncher is attached, so storage gets them \
                     at its next launch"
                ),
            }
        }
        answer
    }

    /// [`Self::apply`] under the state lock; sets `storage_changed` to the new generation when the committed document
    /// changed storage's values.
    fn apply_locked(
        &self,
        principal: PrincipalId,
        key: &str,
        if_match: Option<&str>,
        body: &[u8],
        request: &RequestId,
        storage_changed: &mut Option<u64>,
    ) -> Answer {
        let refuse = |c: ErrorCode| Answer::Refused(Refusal::problem(c));
        let digest = rec::sha256(body);
        let idem = (principal.to_text(), key.to_owned());
        // held to the end: the If-Match check and the append are one step for every apply
        let mut st = self.state();
        // SEAM-17 INV-MGT-10: the same key and body replay the first answer; another body is a conflict
        if let Some(r) = st.replays.iter().find(|r| r.key == idem) {
            if r.digest != digest {
                return refuse(err::ERR_IDEMPOTENCY_KEY_REUSED);
            }
            return Answer::ReplayedTagged(200, r.body.clone(), r.tag.clone());
        }
        let from = st.current.as_ref().map_or(0, |c| c.generation);
        // SEAM-17 INV-MGT-11: apply is never blind: If-Match on the current generation ("0" before the first apply)
        match if_match {
            None => return refuse(err::ERR_PRECONDITION_REQUIRED),
            Some(t) if t != format!("\"{from}\"") => return refuse(err::ERR_REVISION_CONFLICT),
            Some(_) => {}
        }
        // SEAM-17 INV-MGT-34: SEAM-17 §3.22 interim (owner ruling nv-stx3, 14 November 2026): the `services` section
        // only; every other §3.22 section is ERR_FEATURE_PLANNED naming it, never accepted and ignored
        let document = match rec::check_document(body) {
            Ok(d) => d,
            Err(e) => return refused_document(e),
        };
        let Some(to) = from.checked_add(1) else {
            return refuse(err::ERR_INTERNAL);
        };
        let payload = match rec::encode(&DesiredRecord {
            document: document.canonical.clone(),
            generation: to,
            issuer_principal: *principal.as_bytes(),
        }) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(error = %e, "config apply: no 0x8081 record");
                return refuse(err::ERR_LIMIT_EXCEEDED);
            }
        };
        let Some(at) =
            super::claim_audit::unix_ns(self.wall_origin_ms.saturating_add(self.now_ms()))
        else {
            return refuse(err::ERR_INTERNAL);
        };
        {
            let Ok(mut journal) = self.journal.lock() else {
                return refuse(mgt::MGT_LOCAL_PERSIST_FAILED);
            };
            let Some(node) = journal.node_id() else {
                return refuse(err::ERR_INTERNAL);
            };
            // the batch's audit record carries this request's ID, so an unknown outcome reconciles by it
            let audit = match super::claim_audit::in_request(request, || {
                applied_audit_record(node, at, *principal.as_bytes())
            }) {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!(error = %e, "config apply: no audit record");
                    return refuse(err::ERR_INTERNAL);
                }
            };
            let batch = vec![(RECORD_TYPE, PAYLOAD_VERSION, payload), audit];
            // SEAM-19 INV-DEP-09: one change is one batch, in force only after its fdatasync
            // SEAM-17 INV-MGT-07: the record and its audit record share that batch; no 2xx before it is durable
            if let Err(e) = journal.append_batch(&batch) {
                tracing::warn!(error = %e, "config apply: the 0x8081 batch was not journalled");
                let code = e.code(PersistPhase::Append);
                // SEAM-20 INV-ERR-13: the batch may be durable; its audit record holds `request`
                if code == err::ERR_OUTCOME_UNKNOWN {
                    return Answer::Refused(Refusal::outcome_unknown(
                        super::local::request_reconcile(request),
                    ));
                }
                return refuse(code);
            }
        }
        let services = document
            .services
            .iter()
            .map(|s| s.service.clone())
            .collect();
        // CP-001 P2 (module doc, "Relaunch on apply"): storage's values before and after, an absent entry a value too
        let before = storage_values_digest(st.current.as_ref().map(|c| &c.document), STORAGE);
        if before != storage_values_digest(Some(&document), STORAGE) {
            *storage_changed = Some(to);
        }
        st.current = Some(Applied {
            generation: to,
            document,
        });
        tracing::info!(
            f.generation = to,
            operation = APPLY_OPERATION,
            "config apply: the desired configuration is journalled; roles get it at their next launch"
        );
        let tag = format!("\"{to}\"");
        let Ok(b) = serde_json::to_vec(&ConfigApplied {
            generation: DesiredGeneration::new(to),
            services,
        }) else {
            // in force and journalled; only the answer failed to render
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

impl DesiredConfigHost {
    /// `POST /v1/system/config/validate` after the route's head checks (S1.6 task 5): the candidate through apply's own
    /// document check ([`rec::check_document`], refused by [`refused_document`] exactly as apply refuses it), then its
    /// redacted diff against the applied document. Reads the state only: nothing is journalled, audited or kept.
    pub(crate) fn validate(&self, body: &[u8]) -> Answer {
        // SEAM-17 INV-MGT-34: one document check for apply and validate, so validate never accepts what apply refuses
        let candidate = match rec::check_document(body) {
            Ok(d) => d,
            Err(e) => return refused_document(e),
        };
        let (generation, changes) = {
            let st = self.state();
            let current = st.current.as_ref();
            (
                current.map_or(nv_stx_mgmt_api::config::NO_DESIRED_GENERATION, |c| {
                    DesiredGeneration::new(c.generation)
                }),
                diff(current.map(|c| &c.document), &candidate),
            )
        };
        let truncated = changes.len() > MAX_CHANGES;
        let Ok(b) = serde_json::to_vec(&ConfigValidation {
            valid: true,
            generation,
            changes: changes.into_iter().take(MAX_CHANGES).collect(),
            truncated,
        }) else {
            return Answer::Refused(Refusal::problem(err::ERR_INTERNAL));
        };
        Answer::Json(200, b)
    }
}

/// The leaves of a document's `services` values by dotted path (`services.<role>.values[.<key>...]`): a scalar, an
/// array and an empty object are leaves; a non-empty object is walked. Two keys can name one path (a key `a.b` and
/// `a: {b}`), so a path holds every leaf under it in document order.
fn leaves(d: &DesiredDocument) -> BTreeMap<String, Vec<&serde_json::Value>> {
    type Leaves<'a> = BTreeMap<String, Vec<&'a serde_json::Value>>;
    fn walk<'a>(
        out: &mut Leaves<'a>,
        path: &str,
        o: &'a serde_json::Map<String, serde_json::Value>,
    ) {
        for (k, v) in o {
            let p = format!("{path}.{k}");
            match v {
                serde_json::Value::Object(x) if !x.is_empty() => walk(out, &p, x),
                _ => out.entry(p).or_default().push(v),
            }
        }
    }
    let mut out = Leaves::new();
    for s in &d.services {
        let path = format!("services.{}.values", s.service);
        if s.values.is_empty() {
            // an empty `values` is itself a field, so adding or removing a role with no values is a change
            out.entry(path).or_default();
        } else {
            walk(&mut out, &path, &s.values);
        }
    }
    out
}

/// The redacted diff of `candidate` against `current` (none applied: every candidate field is added): each path whose
/// leaves differ, sorted by path, with its change kind and never a value (SEAM-17 INV-MGT-13).
fn diff(current: Option<&DesiredDocument>, candidate: &DesiredDocument) -> Vec<ConfigChange> {
    let old = current.map(leaves).unwrap_or_default();
    let new = leaves(candidate);
    let mut out = Vec::new();
    for (path, n) in &new {
        let change = match old.get(path) {
            None => ChangeKind::Added,
            Some(o) if o != n => ChangeKind::Changed,
            Some(_) => continue,
        };
        out.push((path, change));
    }
    for path in old.keys().filter(|p| !new.contains_key(*p)) {
        out.push((path, ChangeKind::Removed));
    }
    out.sort();
    out.into_iter()
        .map(|(path, change)| ConfigChange {
            path: path.clone(),
            change,
        })
        .collect()
}

/// A document refusal, for apply and validate alike: a planned section is `ERR_FEATURE_PLANNED` naming it; any other is `MGT_FIELD_INVALID` naming
/// its fixed path (never a value); a document over the record's ceiling is `ERR_LIMIT_EXCEEDED`.
fn refused_document(e: DocumentError) -> Answer {
    tracing::debug!(path = e.path(), reason = %e, "config apply/validate: document refused");
    Answer::Refused(match e {
        DocumentError::Planned(section) => Refusal::Problem {
            code: err::ERR_FEATURE_PLANNED,
            status: None,
            field: Some(section),
            reconcile: None,
        },
        DocumentError::Field(p) | DocumentError::Secret(p) => Refusal::field(p),
        DocumentError::TooLarge => Refusal::problem(err::ERR_LIMIT_EXCEEDED),
    })
}

/// The `mgt.config.applied` event of `principal` on `node` at `occurred_unix_ns`; unencoded. No details: the
/// generation and the document's digest are in the batch's `0x8081` record.
pub(crate) fn applied_event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    principal: [u8; 16],
) -> nv_stx_telemetry::audit::proto::AuditEvent {
    use nv_stx_telemetry::audit::proto::{
        self, actor::Actor as ActorForm, audit_outcome::Outcome, audit_source::Source,
        mode_stamp::Mode,
    };
    let scope = proto::TelemetryScope {
        kind: proto::ScopeKind::Node as i32,
        node_id: node.to_vec(),
        ..Default::default()
    };
    proto::AuditEvent {
        schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
        event_id: event_id.to_vec(),
        kind_code: nv_stx_telemetry::audit::kinds::MGT_CONFIG_APPLIED,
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
            resource_kind: "desired_config".into(),
            resource_id: vec![],
        }),
        action: ACTION_CONFIG_APPLY,
        outcome: Some(proto::AuditOutcome {
            outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
        }),
        claim_class: proto::ClaimClass::RuntimeObserved as i32,
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        ..Default::default()
    }
}

/// The journal record (`0x0100`, schema version, the exact SEAM-18 bytes) of [`applied_event`], under a fresh event ID.
fn applied_audit_record(
    node: [u8; 16],
    occurred_unix_ns: i64,
    principal: [u8; 16],
) -> Result<(u16, u16, Vec<u8>), super::core_audit::CoreAuditError> {
    use super::core_audit::CoreAuditError;
    use nv_stx_telemetry::audit::{AuditCodecError, SCHEMA_VERSION, encode};
    let id = nv_stx_types::id::AuditEventId::generate(&mut super::listener::OsEntropy(
        aws_lc_rs::rand::SystemRandom::new(),
    ))
    .map_err(|_| CoreAuditError::Entropy)?;
    let mut ev = applied_event(*id.as_bytes(), node, occurred_unix_ns, principal);
    super::claim_audit::stamp_request(&mut ev);
    let bytes = encode(&ev).map_err(CoreAuditError::Codec)?;
    let version = u16::try_from(SCHEMA_VERSION)
        .map_err(|_| CoreAuditError::Codec(AuditCodecError::Invalid("schema_version")))?;
    Ok((crate::journal::store::AUDIT_RECORD, version, bytes))
}

/// What one role's configuration step before its launch came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Installed {
    /// The applied document has no entry for the role: nothing written; the launch proceeds as before.
    NoEntry,
    /// `services/<role>/effective-<gen>.json` is installed and `current.json` names it.
    Generation(u64),
}

/// Where and how the agent writes a role's configuration before it launches the role (module doc, "Launch").
#[derive(Clone)]
pub(crate) struct RoleConfig {
    /// The applied document's store; `None` when it did not open (a damaged history): nothing is launched.
    pub(crate) desired: Option<Arc<DesiredConfigHost>>,
    /// The parent of the role directories, `/var/lib/nv-stx/services` on a card (packaging creates each
    /// `<role>` directory, `2750 nvstx-agent:nvstx-<role>`; it is never created here).
    pub(crate) services_root: PathBuf,
    /// The node's resource preset (`node.toml` `[resources] preset`, `<name>@<revision>`).
    pub(crate) preset: String,
}

impl RoleConfig {
    /// The effective generation `role`'s `current.json` names now, `None` when none is installed.
    ///
    /// # Errors
    /// The role directory or its `current.json` cannot be read (the text names why).
    pub(crate) fn effective_generation(&self, role: &str) -> Result<Option<u64>, String> {
        let dir = self.services_root.join(role);
        nv_stx_runtime::effective_file::current_generation(&dir)
            .map_err(|e| format!("{}: {e}", dir.display()))
    }

    /// The SHA-256 of the values in `role`'s installed `effective-<generation>.json`, in their canonical bytes: read
    /// back from the file the role is launched with (and verified against its digest), never from the applied
    /// document, so it names what the role got.
    ///
    /// # Errors
    /// The file cannot be read, does not verify, or its values are outside the canonical subset (the text names why).
    pub(crate) fn installed_values_digest(
        &self,
        role: &str,
        generation: u64,
    ) -> Result<[u8; 32], String> {
        let path = self
            .services_root
            .join(role)
            .join(nv_stx_runtime::effective_file::generation_file(generation));
        let bytes = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let effective =
            nv_stx_config::effective::EffectiveConfig::<serde_json::Value>::parse(&bytes, role)
                .map_err(|e| format!("{}: {e}", path.display()))?;
        // condition 4: the agent's own keys are not the applied document's, so the digest compares only what an apply
        // gave
        let mut values = effective.values;
        if let Some(o) = values.as_object_mut() {
            o.retain(|k, _| {
                effective.provenance.get(k).map(String::as_str) != Some(PROVENANCE_AGENT)
            });
        }
        let canonical = nv_stx_config::effective::canonical(&values)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(rec::sha256(&canonical))
    }

    /// Renders and installs `role`'s configuration for the release `artifact`, if the applied document names the
    /// role, with `agent`'s keys merged in under provenance [`PROVENANCE_AGENT`].
    ///
    /// # Errors
    /// Why the role must not be launched: no store, an applied key that is also one of `agent`'s (the release pins it),
    /// a render refusal, or an install failure.
    pub(crate) fn install(
        &self,
        role: &str,
        artifact: &ArtifactDigest,
        agent: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<Installed, String> {
        let Some(store) = self.desired.as_ref() else {
            return Err("the desired configuration store did not open".into());
        };
        let Some(applied) = store.current() else {
            tracing::warn!(role, "no desired config for {role}: launched without one");
            return self.no_entry(role, artifact, agent);
        };
        let Some(values) = applied.document.values_for(role) else {
            tracing::warn!(
                role,
                f.generation = applied.generation,
                "no desired config for {role}: launched without one"
            );
            return self.no_entry(role, artifact, agent);
        };
        let provenance: BTreeMap<String, String> = values
            .keys()
            .map(|k| (k.clone(), PROVENANCE_DESIRED.to_owned()))
            .collect();
        let generation = self.put(role, artifact, values.clone(), provenance, agent)?;
        tracing::info!(role, f.generation = generation, f.desired_generation = applied.generation,
            release = %artifact, "the role's effective configuration is installed");
        Ok(Installed::Generation(generation))
    }

    /// CP-012 PR 3c (the XO's ruling on 3b's M2): with no applied entry for `role`, the role keeps the configuration it
    /// runs on, but the agent's keys in it follow the release. When `agent` differs from the agent keys of the
    /// installed `current.json`, that file's other keys (with their provenance) are rendered again with `agent`'s, as
    /// the next generation; when they are equal, nothing is written ([`Installed::NoEntry`]). With nothing installed, an
    /// empty `agent` is [`Installed::NoEntry`] as before; a non-empty one is refused: the pinned provider would not
    /// load.
    ///
    /// # Errors
    /// The installed file cannot be read, a key collides as in [`Self::install`], or a pin has no configuration to
    /// carry it.
    fn no_entry(
        &self,
        role: &str,
        artifact: &ArtifactDigest,
        agent: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<Installed, String> {
        // only storage's configuration carries agent keys; every other role keeps the file it runs on, unread
        if role != STORAGE && agent.is_empty() {
            return Ok(Installed::NoEntry);
        }
        let dir = self.services_root.join(role);
        let read = || -> Result<Option<(u64, nv_stx_config::effective::EffectiveConfig<serde_json::Value>)>, String> {
            let Some(c) = nv_stx_runtime::effective_file::current_generation(&dir)
                .map_err(|e| format!("{}: {e}", dir.display()))?
            else {
                return Ok(None);
            };
            let path = dir.join(nv_stx_runtime::effective_file::generation_file(c));
            let bytes = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            nv_stx_config::effective::EffectiveConfig::<serde_json::Value>::parse(&bytes, role)
                .map(|e| Some((c, e)))
                .map_err(|e| format!("{}: {e}", path.display()))
        };
        let (c, effective) = match read() {
            Ok(Some(found)) => found,
            // nothing installed, or a file the role refuses itself at start: no pin, nothing written (as before)
            Ok(None) | Err(_) if agent.is_empty() => return Ok(Installed::NoEntry),
            Ok(None) => {
                return Err(format!(
                    "{role} has no configuration to carry the release's pinned native dependency: apply a {role} \
                     entry"
                ));
            }
            Err(why) => return Err(why),
        };
        let serde_json::Value::Object(mut values) = effective.values else {
            return Err(format!("{role}'s installed values are not an object"));
        };
        let mut provenance = effective.provenance;
        let is_agent = |p: Option<&String>| p.map(String::as_str) == Some(PROVENANCE_AGENT);
        let installed: serde_json::Map<String, serde_json::Value> = values
            .iter()
            .filter(|(k, _)| is_agent(provenance.get(*k)))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        if installed == *agent {
            return Ok(Installed::NoEntry);
        }
        values.retain(|k, _| !is_agent(provenance.get(k)));
        provenance.retain(|_, p| p != PROVENANCE_AGENT);
        let generation = self.put(role, artifact, values, provenance, agent)?;
        tracing::info!(role, f.generation = generation, f.from_generation = c, release = %artifact,
            "no desired config for {role}: its installed configuration is rendered again with the release's pinned \
             native dependency");
        Ok(Installed::Generation(generation))
    }

    /// Renders `values` (with `provenance`) and `agent`'s keys (provenance [`PROVENANCE_AGENT`]) for the release
    /// `artifact` and installs them: the current generation when the bytes are the same, else the next.
    ///
    /// # Errors
    /// A key of `agent` already in `values` (the release pins it), a render refusal, or an install failure.
    fn put(
        &self,
        role: &str,
        artifact: &ArtifactDigest,
        mut values: serde_json::Map<String, serde_json::Value>,
        mut provenance: BTreeMap<String, String>,
        agent: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<u64, String> {
        let text = artifact.to_string();
        let release = text.strip_prefix("sha256:").unwrap_or(&text);
        // the SEAM-19 owner's ruling: an applied key the agent derives from the release is refused, never overridden
        if let Some(k) = agent.keys().find(|k| values.contains_key(*k)) {
            return Err(format!(
                "the applied document sets {role}'s `{k}`, which the release's pinned native dependency provides"
            ));
        }
        provenance.extend(
            agent
                .keys()
                .map(|k| (k.clone(), PROVENANCE_AGENT.to_owned())),
        );
        values.extend(agent.iter().map(|(k, v)| (k.clone(), v.clone())));
        let render = |generation: u64| {
            nv_stx_config::effective::render(
                role,
                generation,
                release,
                &self.preset,
                serde_json::Value::Object(values.clone()),
                &provenance,
            )
            .map_err(|e| format!("the {role} configuration does not render: {e}"))
        };
        let dir = self.services_root.join(role);
        // The effective generation is the role directory's own (SEAM-19 §3.10, "+1 per rendered change"), never the
        // desired document's: the same rendering keeps the current generation, any change (a new document, a new
        // release, a new preset) is the next one, so a release activated without a new apply still launches
        let current = nv_stx_runtime::effective_file::current_generation(&dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        let (generation, bytes) = match current {
            Some(c) => {
                let same = render(c)?;
                let on_disk =
                    std::fs::read(dir.join(nv_stx_runtime::effective_file::generation_file(c)))
                        .map_err(|e| {
                            format!("{}: generation {c} unreadable: {e}", dir.display())
                        })?;
                if same == on_disk {
                    (c, same)
                } else {
                    let next = c
                        .checked_add(1)
                        .ok_or_else(|| format!("{}: generation {c} is the last", dir.display()))?;
                    (next, render(next)?)
                }
            }
            None => (1, render(1)?),
        };
        // 0440, the directory's setgid group (the role's); never a chown here (SEAM-19 §3.5)
        nv_stx_runtime::effective_file::install(&dir, generation, &bytes, 0o440, None).map_err(
            |e| {
                format!(
                    "{}: generation {generation} was not installed: {e}",
                    dir.display()
                )
            },
        )?;
        Ok(generation)
    }
}

/// The `0x8081` fold owner (one document per node; the last frame per key), for every caller of `Store::compact`.
// Store::compact has no service caller yet (owed to the journal wiring, WP-D0-05 S4c-2d, with the other owners)
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) struct DesiredConfigFold;

fn generation_of(f: &Frame) -> Result<u64, FoldError> {
    rec::decode(&f.payload, f.payload_version)
        .map(|r| r.generation)
        .map_err(|_| FoldError::Undecodable("a 0x8081 record does not decode"))
}

impl FoldOwner for DesiredConfigFold {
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
        let fold =
            |frames: &[&Frame]| fold_frames(frames.iter().copied()).map_err(FoldError::Refused);
        if fold(full)? != fold(folded)? {
            return Err(FoldError::Refused(
                "the fold would change the applied desired configuration",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    const ADMIN: [u8; 16] = [0x70, 0x72, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x07];

    fn frame(seq: u64, generation: u64, doc: &str) -> Frame {
        Frame {
            seq,
            record_type: RECORD_TYPE,
            payload_version: PAYLOAD_VERSION,
            flags: 0,
            payload: rec::encode(&DesiredRecord {
                document: doc.as_bytes().to_vec(),
                generation,
                issuer_principal: ADMIN,
            })
            .unwrap(),
        }
    }

    const EMPTY: &str = r#"{"services":[]}"#;
    const KMS: &str = r#"{"services":[{"service":"kms","values":{"state_dir":"/s"}}]}"#;

    /// The start-up fold: the last frame wins; DENY a repeated or lower generation, a stored document apply would
    /// refuse and a non-canonical one, as a damaged history (never "nothing applied"); PRESERVE no frame as none.
    #[test]
    fn the_fold_keeps_the_last_generation_and_refuses_a_damaged_history() {
        assert!(fold_frames(std::iter::empty()).unwrap().is_none());
        let (a, b) = (frame(3, 1, EMPTY), frame(7, 2, KMS));
        let s = fold_frames([&a, &b].into_iter()).unwrap().unwrap();
        assert_eq!(s.generation, 2);
        assert!(s.document.values_for("kms").is_some());
        assert!(fold_frames([&a, &b, &frame(9, 2, EMPTY)].into_iter()).is_err());
        assert!(fold_frames([&b, &frame(9, 1, EMPTY)].into_iter()).is_err());
        let planned = frame(9, 3, r#"{"network":{}}"#);
        assert!(fold_frames([&a, &planned].into_iter()).is_err());
        let spaced = frame(9, 3, r#"{ "services": [] }"#);
        assert!(fold_frames([&a, &spaced].into_iter()).is_err());
    }

    /// The fold owner: DENY dropping the last generation's frame or a frame that does not decode; PRESERVE dropping an
    /// older generation and a folded document equal to the full one.
    #[test]
    fn the_fold_owner_keeps_the_document() {
        let o = DesiredConfigFold;
        assert_eq!(o.record_types(), &[0x8081]);
        assert!(crate::journal::fold::FOLD_ELIGIBLE.contains(&RECORD_TYPE));
        let (a, b) = (frame(3, 1, EMPTY), frame(7, 2, KMS));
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

    /// The audit event: the registered kind, action 97, accepted by the SEAM-18 codec, with no document value in it.
    #[test]
    fn the_audit_event_encodes_under_its_kind() {
        let ev = applied_event([0xa0; 16], [0x6e; 16], 1_762_400_000_000_000_000, ADMIN);
        let bytes = nv_stx_telemetry::audit::encode(&ev).unwrap();
        let back = nv_stx_telemetry::audit::decode(&bytes).unwrap();
        assert_eq!(
            back.event().kind_code,
            nv_stx_telemetry::audit::kinds::MGT_CONFIG_APPLIED
        );
        assert_eq!(back.event().action, ACTION_CONFIG_APPLY);
        assert_eq!(ACTION_CONFIG_APPLY, 97);
    }

    /// CP-001 / S4.23 T2 (b) P1 (XO, the --merge ruling, item 2): storage's effective configuration is exactly the
    /// applied document's storage values. An apply holding unrelated values and `webhook_egress` installs both (the
    /// survival half: what `config apply --merge` sends is rendered whole); a later plain apply of a saved document
    /// whose storage entry has no `webhook_egress` installs the next generation, and `current.json` no longer holds it
    /// while the unrelated value stays. Relaunching storage on it is P2's.
    #[test]
    fn p1_a_plain_apply_without_webhook_egress_drops_it_from_current_json() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!(
            "nvstx-desired-p1-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
            crate::journal::store::Store::open_settled(&d.join("journal"), [0x4e; 16]).unwrap(),
        ));
        let host = Arc::new(DesiredConfigHost::open(j, 1_762_400_000_000).unwrap());
        let admin = PrincipalId::from_bytes([0x70; 16]).unwrap();
        let rq = RequestId::from_bytes([0x44; 16]).unwrap();
        let with = br#"{"services":[{"service":"storage","values":{"listener":{"port":9000},"webhook_egress":{"webhook_trust_anchors":"/var/lib/nv-stx/services/storage/webhook/hooks-ca.pem"}}},{"service":"kms","values":{"state_dir":"/s"}}]}"#;
        let without = br#"{"services":[{"service":"storage","values":{"listener":{"port":9000}}},{"service":"kms","values":{"state_dir":"/s"}}]}"#;
        let applied = |key: &str, tag: &str, body: &[u8]| {
            let Answer::Tagged(200, _, t) = host.apply(admin, key, Some(tag), body, &rq) else {
                panic!("the apply was not accepted");
            };
            t
        };
        let services = d.join("services");
        std::fs::create_dir_all(services.join("storage")).unwrap();
        std::fs::set_permissions(
            services.join("storage"),
            std::fs::Permissions::from_mode(0o750),
        )
        .unwrap();
        let cfg = RoleConfig {
            desired: Some(Arc::clone(&host)),
            services_root: services.clone(),
            preset: "empty-core@2".to_owned(),
        };
        let release = ArtifactDigest([0xa1; 32]);
        let current = || {
            let b = std::fs::read(
                services
                    .join("storage")
                    .join(nv_stx_runtime::effective_file::CURRENT),
            )
            .unwrap();
            nv_stx_config::effective::EffectiveConfig::<serde_json::Value>::parse(&b, "storage")
                .unwrap()
        };

        assert_eq!(applied("k-p1-with-0001", "\"0\"", with), "\"1\"");
        assert_eq!(
            cfg.install("storage", &release, &serde_json::Map::new()),
            Ok(Installed::Generation(1))
        );
        let one = current();
        assert_eq!(one.generation, 1);
        assert_eq!(one.values["listener"]["port"], 9000, "survives");
        assert!(one.values.get("webhook_egress").is_some());

        assert_eq!(applied("k-p1-without-01", "\"1\"", without), "\"2\"");
        assert_eq!(
            cfg.install("storage", &release, &serde_json::Map::new()),
            Ok(Installed::Generation(2)),
            "the generation went up"
        );
        let two = current();
        assert_eq!(two.generation, 2);
        assert!(
            two.values.get("webhook_egress").is_none(),
            "a plain apply without the table drops it: {:?}",
            two.values
        );
        assert_eq!(two.values["listener"]["port"], 9000);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// CP-012 PR 3 (the SEAM-19 owner's ruling P3, conditions 4 and the operator refusal): the agent's `ec_provider`
    /// is rendered with provenance `agent`; the installed digest skips it, so it equals the applied document's; a pin
    /// change is a new generation. DENY: an applied document that sets `ec_provider` itself is refused while the agent
    /// provides it, and nothing is installed.
    #[test]
    fn cp012_the_agent_ec_provider_renders_as_agent_and_the_digest_skips_it() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!(
            "nvstx-desired-cp012-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
            crate::journal::store::Store::open_settled(&d.join("journal"), [0x4e; 16]).unwrap(),
        ));
        let host = Arc::new(DesiredConfigHost::open(j, 1_762_400_000_000).unwrap());
        let admin = PrincipalId::from_bytes([0x70; 16]).unwrap();
        let rq = RequestId::from_bytes([0x44; 16]).unwrap();
        let plain = br#"{"services":[{"service":"storage","values":{"listener":{"port":9000}}}]}"#;
        let operator = br#"{"services":[{"service":"storage","values":{"listener":{"port":9000},"ec_provider":{"library":"/x/lib.so","sha256":"00"}}}]}"#;
        let applied = |key: &str, tag: &str, body: &[u8]| {
            let Answer::Tagged(200, _, t) = host.apply(admin, key, Some(tag), body, &rq) else {
                panic!("the apply was not accepted");
            };
            t
        };
        let services = d.join("services");
        std::fs::create_dir_all(services.join("storage")).unwrap();
        std::fs::set_permissions(
            services.join("storage"),
            std::fs::Permissions::from_mode(0o750),
        )
        .unwrap();
        let cfg = RoleConfig {
            desired: Some(Arc::clone(&host)),
            services_root: services.clone(),
            preset: "empty-core@2".to_owned(),
        };
        let release = ArtifactDigest([0xa1; 32]);
        let ec = |lib: &str| {
            let mut m = serde_json::Map::new();
            m.insert(
                "ec_provider".to_owned(),
                serde_json::json!({"library": lib, "sha256": "ab".repeat(32)}),
            );
            m
        };
        let current = || {
            let b = std::fs::read(
                services
                    .join("storage")
                    .join(nv_stx_runtime::effective_file::CURRENT),
            )
            .unwrap();
            nv_stx_config::effective::EffectiveConfig::<serde_json::Value>::parse(&b, "storage")
                .unwrap()
        };

        assert_eq!(applied("k-cp012-plain-01", "\"0\"", plain), "\"1\"");
        // ALLOW: rendered, provenance agent; the applied key keeps provenance desired
        assert_eq!(
            cfg.install("storage", &release, &ec("/v1/lib.so")),
            Ok(Installed::Generation(1))
        );
        let one = current();
        assert_eq!(one.values["ec_provider"]["library"], "/v1/lib.so");
        assert_eq!(one.provenance["ec_provider"], PROVENANCE_AGENT);
        assert_eq!(one.provenance["listener"], PROVENANCE_DESIRED);
        // condition 4: the installed digest is the applied document's
        let want = storage_values_digest(host.current().map(|a| a.document).as_ref(), STORAGE);
        assert_eq!(cfg.installed_values_digest("storage", 1).ok(), want);
        // the same pin keeps the generation; another library (a rollback or an upgrade) is the next one
        assert_eq!(
            cfg.install("storage", &release, &ec("/v1/lib.so")),
            Ok(Installed::Generation(1))
        );
        assert_eq!(
            cfg.install("storage", &release, &ec("/v0/lib.so")),
            Ok(Installed::Generation(2))
        );
        assert_eq!(current().values["ec_provider"]["library"], "/v0/lib.so");
        // no pin: the file has no ec_provider (today's behaviour)
        assert_eq!(
            cfg.install("storage", &release, &serde_json::Map::new()),
            Ok(Installed::Generation(3))
        );
        assert!(current().values.get("ec_provider").is_none());

        // DENY: an operator-supplied ec_provider while the release pins one
        assert_eq!(applied("k-cp012-operat-1", "\"1\"", operator), "\"2\"");
        let e = cfg
            .install("storage", &release, &ec("/v1/lib.so"))
            .unwrap_err();
        assert!(e.contains("`ec_provider`"), "{e}");
        assert_eq!(current().generation, 3, "nothing installed");
        // without a pin the operator's table renders as before
        assert_eq!(
            cfg.install("storage", &release, &serde_json::Map::new()),
            Ok(Installed::Generation(4))
        );
        assert_eq!(current().provenance["ec_provider"], PROVENANCE_DESIRED);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// CP-012 PR 3c (the XO's ruling on 3b's M2): with no storage entry applied, an upgrade to a release pinning
    /// another library renders the installed configuration again with the new `ec_provider` (its applied keys kept);
    /// the same pin writes nothing; an upgrade to an unpinned release drops it. DENY: with nothing installed a pin is
    /// refused (it could not load). PRESERVE: nothing installed and no pin, and another role, are `NoEntry` as before.
    #[test]
    fn cp012_with_no_storage_entry_the_installed_config_follows_the_pin() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!(
            "nvstx-desired-cp012c-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
            crate::journal::store::Store::open_settled(&d.join("journal"), [0x4e; 16]).unwrap(),
        ));
        let host = Arc::new(DesiredConfigHost::open(j, 1_762_400_000_000).unwrap());
        let admin = PrincipalId::from_bytes([0x70; 16]).unwrap();
        let rq = RequestId::from_bytes([0x44; 16]).unwrap();
        let with = br#"{"services":[{"service":"storage","values":{"listener":{"port":9000}}}]}"#;
        let without = br#"{"services":[{"service":"kms","values":{"state_dir":"/s"}}]}"#;
        let applied = |key: &str, tag: &str, body: &[u8]| {
            let Answer::Tagged(200, _, t) = host.apply(admin, key, Some(tag), body, &rq) else {
                panic!("the apply was not accepted");
            };
            t
        };
        let role_dirs = |root: &std::path::Path| {
            for r in ["storage", "kms"] {
                std::fs::create_dir_all(root.join(r)).unwrap();
                std::fs::set_permissions(root.join(r), std::fs::Permissions::from_mode(0o750))
                    .unwrap();
            }
        };
        let services = d.join("services");
        role_dirs(&services);
        let cfg = RoleConfig {
            desired: Some(Arc::clone(&host)),
            services_root: services.clone(),
            preset: "empty-core@2".to_owned(),
        };
        // the library FILE digests of two releases' bytes (the resolver's own, rendered as given)
        let file_digest =
            |b: &[u8]| -> String { rec::sha256(b).iter().map(|x| format!("{x:02x}")).collect() };
        let ec = |lib: &str, bytes: &[u8]| {
            let mut m = serde_json::Map::new();
            m.insert(
                EC_PROVIDER_KEY.to_owned(),
                serde_json::json!({"library": lib, "sha256": file_digest(bytes)}),
            );
            m
        };
        let (v1, v2) = (b"ec library v1".as_slice(), b"ec library v2".as_slice());
        let current = || {
            let b = std::fs::read(
                services
                    .join("storage")
                    .join(nv_stx_runtime::effective_file::CURRENT),
            )
            .unwrap();
            nv_stx_config::effective::EffectiveConfig::<serde_json::Value>::parse(&b, "storage")
                .unwrap()
        };
        let (r1, r2) = (ArtifactDigest([0xa1; 32]), ArtifactDigest([0xa2; 32]));

        assert_eq!(applied("k-cp012c-with-01", "\"0\"", with), "\"1\"");
        assert_eq!(
            cfg.install("storage", &r1, &ec("/v1/lib.so", v1)),
            Ok(Installed::Generation(1))
        );
        assert_eq!(applied("k-cp012c-wout-01", "\"1\"", without), "\"2\"");
        // the same release and pin: nothing written
        assert_eq!(
            cfg.install("storage", &r1, &ec("/v1/lib.so", v1)),
            Ok(Installed::NoEntry)
        );
        assert_eq!(current().generation, 1);
        // ALLOW: the upgrade to a release pinning v2 renders v2's library, by its file digest; the applied key stays
        assert_eq!(
            cfg.install("storage", &r2, &ec("/v2/lib.so", v2)),
            Ok(Installed::Generation(2))
        );
        let two = current();
        assert_eq!(two.values[EC_PROVIDER_KEY]["library"], "/v2/lib.so");
        assert_eq!(
            two.values[EC_PROVIDER_KEY]["sha256"],
            file_digest(v2).as_str()
        );
        assert_eq!(two.provenance[EC_PROVIDER_KEY], PROVENANCE_AGENT);
        assert_eq!(two.values["listener"]["port"], 9000);
        assert_eq!(two.provenance["listener"], PROVENANCE_DESIRED);
        // an unpinned release drops it; then nothing more to write
        assert_eq!(
            cfg.install("storage", &r1, &serde_json::Map::new()),
            Ok(Installed::Generation(3))
        );
        assert!(current().values.get(EC_PROVIDER_KEY).is_none());
        assert_eq!(current().values["listener"]["port"], 9000);
        assert_eq!(
            cfg.install("storage", &r1, &serde_json::Map::new()),
            Ok(Installed::NoEntry)
        );
        // PRESERVE: another role with no entry is not read or written
        assert_eq!(
            cfg.install("kms", &r1, &serde_json::Map::new()).map(|_| ()),
            Ok(())
        );

        // DENY: nothing installed and a pin: refused; PRESERVE: nothing installed and no pin
        let empty = d.join("services-empty");
        role_dirs(&empty);
        let fresh = RoleConfig {
            desired: Some(Arc::clone(&host)),
            services_root: empty,
            preset: "empty-core@2".to_owned(),
        };
        let e = fresh
            .install("storage", &r2, &ec("/v2/lib.so", v2))
            .unwrap_err();
        assert!(e.contains("no configuration to carry"), "{e}");
        assert_eq!(
            fresh.install("storage", &r2, &serde_json::Map::new()),
            Ok(Installed::NoEntry)
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// CP-001 / S4.23 T2 (b) P2, the trigger (module doc, "Relaunch on apply"): the attached relauncher is told, with the
    /// new generation, exactly when the committed document changed storage's values; an absent storage entry is a value
    /// of its own. ALLOW: storage added, changed and removed each tell once. DENY: a document whose storage values are
    /// unchanged (only another role's changed), a second document without storage, a replay, a refused apply (stale
    /// If-Match) and any apply before the relauncher is attached tell nothing.
    #[test]
    fn p2_an_apply_tells_the_relauncher_only_when_storage_values_change() {
        struct Told(Mutex<Vec<u64>>);
        impl StorageValuesChanged for Told {
            fn storage_values_changed(self: Arc<Self>, desired_generation: u64) {
                self.0.lock().unwrap().push(desired_generation);
            }
        }
        let d = std::env::temp_dir().join(format!(
            "nvstx-desired-p2-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let j: Arc<Mutex<dyn Journal>> = Arc::new(Mutex::new(
            crate::journal::store::Store::open_settled(&d.join("journal"), [0x4e; 16]).unwrap(),
        ));
        let host = DesiredConfigHost::open(j, 1_762_400_000_000).unwrap();
        let admin = PrincipalId::from_bytes([0x70; 16]).unwrap();
        let rq = RequestId::from_bytes([0x44; 16]).unwrap();
        let s1 = br#"{"services":[{"service":"storage","values":{"marker":"/srv/p2/one"}}]}"#;
        let s1_kms = br#"{"services":[{"service":"kms","values":{"state_dir":"/s"}},{"service":"storage","values":{"marker":"/srv/p2/one"}}]}"#;
        let s2 = br#"{"services":[{"service":"storage","values":{"marker":"/srv/p2/two"}}]}"#;
        let no_storage = br#"{"services":[{"service":"kms","values":{"state_dir":"/s"}}]}"#;
        let no_storage_2 = br#"{"services":[{"service":"kms","values":{"state_dir":"/t"}}]}"#;
        let apply = |key: &str, from: u64, body: &[u8]| {
            host.apply(admin, key, Some(&format!("\"{from}\"")), body, &rq)
        };
        // before the relauncher is attached: journalled, nobody told
        assert!(matches!(apply("k-p2-0", 0, s1), Answer::Tagged(200, ..)));
        let told = Arc::new(Told(Mutex::new(Vec::new())));
        let as_dyn: Arc<dyn StorageValuesChanged> = told.clone();
        host.set_storage_relauncher(Arc::downgrade(&as_dyn));
        let seen = || told.0.lock().unwrap().clone();
        // unchanged storage values (another role added): nothing
        assert!(matches!(
            apply("k-p2-1", 1, s1_kms),
            Answer::Tagged(200, ..)
        ));
        assert_eq!(seen(), Vec::<u64>::new());
        // changed: told with the new generation
        assert!(matches!(apply("k-p2-2", 2, s2), Answer::Tagged(200, ..)));
        assert_eq!(seen(), [3]);
        // a replay of that apply and a refused (stale) apply: nothing more
        assert!(matches!(
            apply("k-p2-2", 2, s2),
            Answer::ReplayedTagged(200, ..)
        ));
        assert!(matches!(apply("k-p2-x", 2, s1), Answer::Refused(_)));
        assert_eq!(seen(), [3]);
        // removed (present to absent is a change), then absent to absent is not
        assert!(matches!(
            apply("k-p2-3", 3, no_storage),
            Answer::Tagged(200, ..)
        ));
        assert!(matches!(
            apply("k-p2-4", 4, no_storage_2),
            Answer::Tagged(200, ..)
        ));
        assert_eq!(seen(), [3, 4]);
        // absent to present again
        assert!(matches!(apply("k-p2-5", 5, s1), Answer::Tagged(200, ..)));
        assert_eq!(seen(), [3, 4, 6]);
        // the digest: canonical bytes, independent oracle (aws-lc over the literal canonical form)
        let doc = rec::check_document(s2).unwrap();
        let want =
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, br#"{"marker":"/srv/p2/two"}"#);
        assert_eq!(
            storage_values_digest(Some(&doc), STORAGE)
                .unwrap()
                .as_slice(),
            want.as_ref()
        );
        assert_eq!(storage_values_digest(None, STORAGE), None);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The record's ceiling is the route's body bound, so every accepted body fits one record.
    #[test]
    fn the_route_bound_is_the_record_ceiling() {
        assert_eq!(nv_stx_mgmt_api::config::MAX_APPLY_BYTES, rec::MAX_DOCUMENT);
    }
}
