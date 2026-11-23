//! The agent as the producer of the helper's `UnitControl` requests (WP-D3-07 slice 4d; SEAM-19 §3.6): at start, for
//! each provider instance of the compiled table `nv_stx_config::bootstrap::INTERIM_PROVIDER_UNITS`, a `Start` of its
//! socket when node.toml's interim `[providers]` hosts it, and a `Stop` when it does not and its admitted release still
//! resolves (an instance removed from `hosted` is stopped at the next agent start).
//!
//! - **One at a time.** `nv-stx-helper drain-queue` takes one request per run and consumes the whole queue first, so
//!   each request is enqueued only after the previous one's result arrived. A request with no result within its wait
//!   ends the pass: nothing is stacked beside it, and the next agent start retries.
//! - **One retry, under a new ID.** The result file does not say whether a refusal was transient (a torn journal read
//!   while the agent appends), and the helper answers a re-delivered `request_id` with its recorded refusal, so a
//!   refused request is sent once more under a fresh `request_id` after a pause.
//! - **Request.** A fresh `OperationId`, this node, the admitted release the agent's supervisor and broker also derive
//!   ([`super::providers::admitted`]), the persisted development epoch of the agent's state machine, and `journal_seq`
//!   = the host journal's last committed sequence (interim: no journal record authorizes a hosted provider until the
//!   installation record exists; SEAM-19 §3.6 step 1). Without a development state machine or a journal sequence
//!   nothing is enqueued (fail closed).
//! - **Write.** `nv_stx_config::helper::enqueue`: `<id>.json.tmp` 0600, `fsync`, rename to `<id>.json`, the
//!   directory `fsync`ed. The result is `results/<id>.json`, read with `nv_stx_config::helper::read_result`.
//! - **Preset drop-in first** (S1.4 (a)). A `Start` of a row whose service the admitted preset budgets is preceded by
//!   the helper's `install_unit` of that service's `50-nv-stx-preset.conf` ([`Producer::request`]); the `Start` is
//!   sent only after the helper executed it.
//! - It runs on its own thread and never on the async runtime; the outcome of each request is logged, nothing else
//!   depends on it (the broker and the supervisor dial whatever is up).
//! - **Only for an instance the journal has never recorded** (the merged rule of #1931 with #1808, XO, 11 November
//!   2026). An instance with any `0x8032` installation record is the provider set's (`super::providers::ProviderSet`,
//!   S2.2 5d-b: its `UnitControl` Start and Stop bound to the instance's deciding record), so [`start`] drops its row
//!   ([`route`]) and no instance gets a Start from both producers, or a Start from one and a Stop from the other.
//!   A host journal that is read-only or holds a `0x8032` frame that does not decode enqueues nothing (fail closed:
//!   which instances it decides is unknown).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::SystemRandom;
use nv_stx_config::bootstrap::{INTERIM_PROVIDER_UNITS, InterimProviderUnit};
use nv_stx_config::helper::{
    self as hq, HelperAction, HelperRequest, Outcome, UnitOp, read_result,
};
use nv_stx_config::preset::PresetDropIn;
use nv_stx_config::provider_run;
use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::id::{NodeId, OperationId};
use nv_stx_types::topology::ServiceRole;

use super::listener::OsEntropy;
use super::providers::{AUTHN_REF, CP020, CP023, ProviderSpec, SupervisorConfig};

/// How long one request's result is waited for (the helper's `TimeoutStartSec` is 300 s; a start is seconds).
pub(crate) const RESULT_WAIT: Duration = Duration::from_secs(60);
/// How often the result is looked for.
const RESULT_POLL: Duration = Duration::from_millis(100);
/// The pause before a refused request is sent once more, under a new `request_id`.
pub(crate) const RETRY_PAUSE: Duration = Duration::from_secs(1);

/// The agent's provider spec of a compiled row's instance, if the agent knows that instance.
pub(crate) fn spec_of(row: &InterimProviderUnit) -> Option<&'static ProviderSpec> {
    [&CP023, &AUTHN_REF, &CP020]
        .into_iter()
        .find(|s| s.instance == row.instance)
}

/// What one request ended as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Answered {
    /// The helper ran it.
    Executed,
    /// The helper refused it: the `DEP_*` code and its detail.
    Refused(Option<String>, String),
    /// No result within the wait, or the request could not be written or read back.
    NoResult(String),
}

/// Where the requests go and how long a result is waited for.
#[derive(Debug, Clone)]
pub(crate) struct Producer {
    /// `<runtime>/helper/queue`.
    pub(crate) queue: PathBuf,
    /// `<runtime>/helper/results`.
    pub(crate) results: PathBuf,
    pub(crate) node: NodeId,
    pub(crate) wait: Duration,
    pub(crate) retry: Duration,
    /// S1.4 (a): the admitted preset's drop-ins by unit; a `Start` of a row whose service has one sends it first.
    pub(crate) dropins: PresetDropins,
}

/// The `50-nv-stx-preset.conf` drop-in of each `.service` unit the admitted preset budgets, keyed by unit
/// (`ResourcePreset::dropins`); empty for an unbudgeted preset.
pub(crate) type PresetDropins = std::sync::Arc<BTreeMap<String, PresetDropIn>>;

/// The `install_unit` request of `service`'s preset drop-in, if the admitted preset budgets it (S1.4 (a); SEAM-19
/// §3.5: a role's limits come only from that drop-in). `None` when the preset does not budget the unit.
pub(crate) fn install_unit_action(dropins: &PresetDropins, service: &str) -> Option<HelperAction> {
    let dropin = dropins.get(service)?.clone();
    let unit = service.parse().ok()?;
    Some(HelperAction::InstallUnit { unit, dropin })
}

/// The `install_unit` request of `role`'s unit preset drop-in (S4.27 PR-2; SEAM-19 §3.5, §3.8 "Render outputs" (1)):
/// the admitted preset's row of `nv-stx-kms.service`, `nv-stx-storage.service` or `nv-stx-lb.service`, sent before the
/// role's start or restart, which is asked for only after the helper executed it.
///
/// # Errors
/// `role` is not one of those three, or the admitted preset has no row for its unit (`DEP_PRESET_UNFIT`): the role is
/// not started (the text names why).
pub(crate) fn role_preset_request(
    role: ServiceRole,
    dropins: &PresetDropins,
) -> Result<HelperAction, String> {
    let unit = match role {
        ServiceRole::Kms => super::kms_launch::KMS_UNIT,
        ServiceRole::Storage => super::storage_launch::STORAGE_UNIT,
        ServiceRole::Lb => super::lb_launch::LB_UNIT,
        other => {
            return Err(format!(
                "role {other:?} has no role unit whose preset drop-in the agent asks for"
            ));
        }
    };
    // SEAM-19 INV-DEP-27: a role runs only inside its preset row's budget; a preset without the row starts nothing
    install_unit_action(dropins, unit).ok_or_else(|| {
        format!(
            "{}: the admitted preset has no budget row for {unit}, so the role is not started without its limits",
            nv_stx_errors::dep::DEP_PRESET_UNFIT
        )
    })
}

impl Producer {
    /// The queue and results below `runtime_dir` (`/run/nv-stx` on a card).
    pub(crate) fn below(runtime_dir: &Path, node: NodeId) -> Self {
        Self {
            queue: runtime_dir.join("helper/queue"),
            results: runtime_dir.join("helper/results"),
            node,
            wait: RESULT_WAIT,
            retry: RETRY_PAUSE,
            dropins: PresetDropins::default(),
        }
    }

    /// The same producer, sending `dropins` before each `Start` it asks for.
    #[must_use]
    pub(crate) fn with_dropins(self, dropins: PresetDropins) -> Self {
        Self { dropins, ..self }
    }

    /// Enqueues one `UnitControl` and waits for its result. A `Start` of a row whose service the admitted preset
    /// budgets first gets that service's `install_unit` (its `50-nv-stx-preset.conf`) under the same `journal_seq` and
    /// epoch, and only after the helper executed it the `Start`: a drop-in refused or with no result is this request's
    /// answer and nothing is started (the unit never runs without its limits).
    pub(crate) fn request(
        &self,
        unit: &InterimProviderUnit,
        op: UnitOp,
        release: ArtifactDigest,
        journal_seq: u64,
        epoch: DevelopmentEpoch,
    ) -> Answered {
        if op == UnitOp::Start
            && let Some(action) = install_unit_action(&self.dropins, unit.service)
        {
            let a = self.ask(action, journal_seq, epoch);
            if a != Answered::Executed {
                tracing::warn!(unit = unit.service, outcome = ?a,
                    "unit control: the preset drop-in was not installed; the unit is not started");
                return a;
            }
        }
        let Ok(unit_name) = unit.socket.parse() else {
            return Answered::NoResult("the compiled unit name does not parse".into());
        };
        self.ask(
            HelperAction::UnitControl {
                unit: unit_name,
                op,
                expected_release: release,
                instance_token: None,
            },
            journal_seq,
            epoch,
        )
    }

    /// Enqueues one request of `action` and waits for its result.
    fn ask(&self, action: HelperAction, journal_seq: u64, epoch: DevelopmentEpoch) -> Answered {
        let Ok(request_id) = OperationId::generate(&mut OsEntropy(SystemRandom::new())) else {
            return Answered::NoResult("the CSPRNG failed".into());
        };
        let req = HelperRequest {
            request_id,
            node_id: self.node,
            journal_seq,
            expected_development_epoch: epoch,
            action,
        };
        if let Err(e) = hq::enqueue(&self.queue, &req) {
            return Answered::NoResult(format!("the request was not written: {}", e.kind()));
        }
        let result = self.results.join(req.file_name());
        let deadline = Instant::now() + self.wait;
        loop {
            if let Ok(bytes) = std::fs::read(&result) {
                return match read_result(&bytes) {
                    Some((Outcome::Executed, _, _)) => Answered::Executed,
                    Some((Outcome::Refused, code, detail)) => Answered::Refused(code, detail),
                    None => Answered::NoResult("the result does not read".into()),
                };
            }
            if Instant::now() >= deadline {
                return Answered::NoResult("no result within the wait".into());
            }
            std::thread::sleep(RESULT_POLL);
        }
    }
}

/// The requests of one agent start, in table order: `Start` for each hosted row whose admitted release resolves,
/// `Stop` for each row not hosted whose admitted release resolves. A hosted row without an admitted release is
/// skipped and logged (the helper would refuse it).
pub(crate) fn plan(
    hosts: &dyn Fn(&str) -> bool,
    cfg: &dyn Fn(&'static ProviderSpec) -> SupervisorConfig,
) -> Vec<(&'static InterimProviderUnit, UnitOp, ArtifactDigest)> {
    let mut out = Vec::new();
    for row in &INTERIM_PROVIDER_UNITS {
        let Some(spec) = spec_of(row) else {
            continue;
        };
        let hosted = hosts(row.instance);
        match super::providers::admitted(&cfg(spec)) {
            Ok(d) => out.push((
                row,
                if hosted { UnitOp::Start } else { UnitOp::Stop },
                ArtifactDigest::from_cbe(d),
            )),
            Err(why) if hosted => {
                tracing::warn!(provider = row.instance, reason = %why, "unit control: hosted, but no admitted release; not started");
            }
            Err(_) => {}
        }
    }
    out
}

/// Runs `plan` one request at a time and logs each outcome. Nothing runs without a persisted epoch and a journal
/// sequence.
pub(crate) fn run(
    producer: &Producer,
    plan: &[(&'static InterimProviderUnit, UnitOp, ArtifactDigest)],
    journal_seq: Option<u64>,
    epoch: Option<DevelopmentEpoch>,
) -> Vec<Answered> {
    let (Some(seq), Some(epoch)) = (journal_seq.filter(|s| *s != 0), epoch) else {
        if !plan.is_empty() {
            tracing::warn!(
                f.requests = plan.len(),
                "unit control: no journal sequence or development epoch; nothing enqueued"
            );
        }
        return Vec::new();
    };
    let mut answers = Vec::with_capacity(plan.len());
    for (row, op, release) in plan {
        let mut a = producer.request(row, *op, *release, seq, epoch);
        if matches!(a, Answered::Refused(..)) {
            std::thread::sleep(producer.retry);
            a = producer.request(row, *op, *release, seq, epoch);
        }
        match &a {
            Answered::Executed => {
                tracing::info!(
                    unit = row.socket,
                    op = op.as_str(),
                    "unit control: executed"
                );
            }
            Answered::Refused(code, detail) => {
                tracing::warn!(unit = row.socket, op = op.as_str(), code = ?code, detail = %detail, "unit control: refused by the helper");
            }
            Answered::NoResult(why) => {
                // §3.6 queue (nv-stx4's condition on #1808): the helper drains the whole queue and acts on one
                // request per run, so a request enqueued beside one still waiting would be dropped with no result;
                // nothing more is enqueued in this pass, and the next agent start retries
                tracing::error!(unit = row.socket, op = op.as_str(), reason = %why, f.skipped = plan.len() - answers.len() - 1,
                    "unit control: no result; nothing more is enqueued until the next agent start");
                answers.push(a);
                break;
            }
        }
        answers.push(a);
    }
    answers
}

/// One `UnitControl` bound to an instance's deciding `0x8032` record: the row, the op that record asks for, the
/// record's release and the record's seq (the helper's A2 binding).
pub(crate) type Bound = (&'static InterimProviderUnit, UnitOp, ArtifactDigest, u64);

/// One planned `UnitControl` of the node.toml rule ([`plan`]): the row, the op and the admitted release.
pub(crate) type Planned = (&'static InterimProviderUnit, UnitOp, ArtifactDigest);

/// The merged rule (XO, 11 November 2026) over this start's requests:
/// - a row whose instance `journal` has never recorded keeps `plan`'s request (#1808's node.toml-hosted rule);
/// - a journal-decided instance the provider set supervises ([`super::providers::HOSTED`]) is dropped, since the
///   provider set produces its `UnitControl`;
/// - any other journal-decided row of [`INTERIM_PROVIDER_UNITS`] (today authn-reference) gets one request bound to
///   its deciding record: a `Start` when that record runs, else a `Stop` (a revoked, removed, disabled or failed
///   installation is stopped at agent start, never left to node.toml).
///
/// # Errors
/// A read-only journal, or one holding a `0x8032` frame that does not decode: which instances it decides is unknown
/// (the text names why).
pub(crate) fn route(
    plan: Vec<Planned>,
    journal: &dyn crate::bootstrap_store::Journal,
) -> Result<(Vec<Planned>, Vec<Bound>), String> {
    // SEAM-19 INV-DEP-07: only a cleanly replayed journal says which instances it decides
    if journal.read_only() {
        return Err(
            "the host journal is read-only (damaged at open, or after an I/O failure)".to_owned(),
        );
    }
    let fold = provider_run::fold(journal.frames().iter().map(|f| {
        (
            f.seq,
            f.record_type,
            f.payload_version,
            f.payload.as_slice(),
        )
    }))
    .map_err(|e| e.to_string())?;
    let supervised = |instance: &str| {
        super::providers::HOSTED
            .iter()
            .any(|s| s.instance == instance)
    };
    let kept = plan
        .into_iter()
        .filter(|(row, op, _)| {
            // SEAM-19 INV-DEP-34: one producer per instance; a journal-decided instance is never #1808's
            let decided = fold.deciding(row.instance).is_some();
            if decided {
                tracing::info!(
                    unit = row.socket,
                    op = op.as_str(),
                    "unit control: the host journal decides this provider; the node.toml rule does not apply"
                );
            }
            !decided
        })
        .collect();
    let bound = INTERIM_PROVIDER_UNITS
        .iter()
        .filter(|row| !supervised(row.instance))
        .filter_map(|row| {
            let (seq, rec) = fold.deciding(row.instance)?;
            let op = if provider_run::runs(rec) {
                UnitOp::Start
            } else {
                UnitOp::Stop
            };
            Some((row, op, ArtifactDigest(rec.artifact), seq))
        })
        .collect();
    Ok((kept, bound))
}

/// Runs `bound` one request at a time, each under its own record's seq, as [`run`] runs a plan (one retry after a
/// refusal; a `NoResult` ends the pass).
pub(crate) fn run_bound(
    producer: &Producer,
    bound: &[Bound],
    epoch: Option<DevelopmentEpoch>,
) -> Vec<Answered> {
    let Some(epoch) = epoch else {
        if !bound.is_empty() {
            tracing::warn!(
                f.requests = bound.len(),
                "unit control: no development epoch; nothing enqueued"
            );
        }
        return Vec::new();
    };
    let mut answers = Vec::with_capacity(bound.len());
    for (row, op, release, seq) in bound {
        let mut a = producer.request(row, *op, *release, *seq, epoch);
        if matches!(a, Answered::Refused(..)) {
            std::thread::sleep(producer.retry);
            a = producer.request(row, *op, *release, *seq, epoch);
        }
        let stop = matches!(a, Answered::NoResult(_));
        tracing::info!(unit = row.socket, op = op.as_str(), f.journal_seq = *seq, outcome = ?a, "unit control: record-bound request");
        answers.push(a);
        if stop {
            break;
        }
    }
    answers
}

/// Plans and runs this start's requests on their own thread (SEAM-19 §3.6 step 1): `journal_seq` is the host
/// journal's last committed sequence and the epoch the development state machine's (the persisted epoch, FIRST on a
/// card that never entered development mode). `devmode` is `None` only when the mode state failed to load, and then
/// nothing is enqueued (fail closed); a production card still enqueues its hosted Starts. The requests are routed by
/// the merged rule ([`route`]): never-recorded rows by node.toml, then the record-bound ones. When the journal cannot
/// say which instances it decides, only the plan's Stops run (the helper stops a provider on an unreadable journal).
/// Returns the request thread, `None` when nothing is enqueued: another producer that queues without the queue's lock
/// beside these requests joins it first (the KMS launch at start).
pub(crate) fn start(
    producer: Producer,
    plan: Vec<(&'static InterimProviderUnit, UnitOp, ArtifactDigest)>,
    journal: &std::sync::Mutex<dyn crate::bootstrap_store::Journal>,
    devmode: Option<&crate::devmode::DevMode>,
) -> Option<std::thread::JoinHandle<()>> {
    let routed = {
        let j = journal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        route(plan.clone(), &*j)
    };
    let (plan, bound) = match routed {
        Ok(r) => r,
        Err(why) => {
            tracing::error!(reason = %why, "unit control: which providers the host journal decides is unknown; only Stops are enqueued");
            (
                plan.into_iter()
                    .filter(|(_, op, _)| *op == UnitOp::Stop)
                    .collect(),
                Vec::new(),
            )
        }
    };
    if plan.is_empty() && bound.is_empty() {
        return None;
    }
    let (seq, epoch) = inputs(journal, devmode);
    let spawned = std::thread::Builder::new()
        .name("unit-control".into())
        .spawn(move || {
            let answers = run(&producer, &plan, seq, epoch);
            // §3.6 queue: nothing is stacked after a request still waiting for the helper
            if !matches!(answers.last(), Some(Answered::NoResult(_))) {
                drop(run_bound(&producer, &bound, epoch));
            }
        });
    match spawned {
        Ok(t) => Some(t),
        Err(e) => {
            tracing::warn!(error = %e, "unit control: the request thread did not start; nothing enqueued");
            None
        }
    }
}

/// `journal_seq` and `expected_development_epoch` of this start's requests: the host journal's last committed
/// sequence, and the development state machine's epoch (`None` when the mode state did not load).
pub(crate) fn inputs(
    journal: &std::sync::Mutex<dyn crate::bootstrap_store::Journal>,
    devmode: Option<&crate::devmode::DevMode>,
) -> (Option<u64>, Option<DevelopmentEpoch>) {
    let seq = journal
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .frames()
        .last()
        .map(|f| f.seq);
    (seq, devmode.map(|d| d.state().epoch))
}

#[cfg(test)]
mod tests;
