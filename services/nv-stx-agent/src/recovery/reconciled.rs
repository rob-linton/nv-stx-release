//! The agent's run marker and its `mgt.recovery.reconciled` record (S2.12 N1, WP-D1-12; SEAM-19 §3.22: "After an
//! SSH/OS recovery the restarted agent records one `mgt.recovery.reconciled` audit event ... with the previous exit
//! (from its unclean-shutdown marker ...), the original timestamps and the session context").
//!
//! - **The marker** is `<agent state dir>/run-marker.json`, beside `supervision-state.json` and written the same way
//!   (a temporary file, `fsync`, rename, directory `fsync`, 0600); only the agent writes it. It holds the kernel boot
//!   ID, when the run reached READY, the same-boot start count (1-based) and the exit: `running` from READY, `clean`
//!   with `stopped_at_ms` on a SIGTERM or SIGINT stop. There is no `planned` exit: the agent has no point where it stops
//!   itself on purpose (a core upgrade's restart is the root updater's `systemctl restart`, which the agent sees as a
//!   SIGTERM), so the restart after a core upgrade is recorded as a recovery too.
//! - **At start**, before READY ([`at_start`]): no marker, an unreadable or garbage one, or a marker of another boot
//!   that stopped clean (an orderly reboot) is a normal start and records nothing. A marker of this boot (any exit), or
//!   of another boot that never stopped clean (an unclean end, then a reboot), is a recovery: one J1 event naming that
//!   previous run, appended durably through the journal before READY. A failed append is logged at error and the start
//!   goes on: the audit failure is visible and recovery is never blocked by it.
//! - **Once per recovered run.** Before the append the marker is rewritten with the same previous run plus the journal
//!   head (`reconciling_after_seq`). A start that finds that field looks for the event among the audit records above it
//!   and records nothing again when it is there, so a start that crashed after the append and before READY is the same
//!   recovery. Only READY ([`Run::ready`]) writes the new run's marker: `run_count` + 1 in the same boot, else 1. Each
//!   run that reached READY and then ended is a new recovery at the next start.
//! - **Content.** The event names the previous run by its boot ID, start count and timestamps; the session context is
//!   empty on this path (the recovery tool restarts the unit and passes nothing). Never a key, token or path.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use aws_lc_rs::rand::SystemRandom;
use nv_stx_telemetry::audit::kinds::MGT_RECOVERY_RECONCILED;
use nv_stx_telemetry::audit::proto::{
    self, actor::Actor as ActorForm, audit_details::Details, audit_outcome::Outcome,
    audit_source::Source, mode_stamp::Mode,
};
use nv_stx_types::id::{AuditEventId, NodeId};
use serde::{Deserialize, Serialize};

use crate::bootstrap_store::JournalBootstrapStore;
use crate::mgmt::listener::OsEntropy;

/// The marker's name in the agent's state directory.
pub(crate) const FILE_NAME: &str = "run-marker.json";
/// The schema tag of v1.
pub(crate) const SCHEMA: &str = "nv-stx.agent-run-marker.v1";
/// A marker longer than this is garbage.
const MAX_BYTES: u64 = 4096;
/// `action` 1, MGT's `unrouted`: the record answers no route.
const ACTION_UNROUTED: u32 = 1;
/// The System actor's and the source's `service`.
const SERVICE: &str = "agent";
/// At most this many audit records above `reconciling_after_seq` are searched for an earlier start's event (it is
/// appended right after that seq was read).
const SEARCH_LIMIT: usize = 256;

/// How a run ended, as its marker says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Exit {
    /// Written at READY: a marker still saying so after the run ended is an unclean exit.
    Running,
    /// Written on the SIGTERM or SIGINT stop.
    Clean,
}

/// The marker's JSON form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Marker {
    pub(crate) schema: String,
    /// The kernel's boot ID, as `/proc/sys/kernel/random/boot_id` prints it (lowercase).
    pub(crate) boot_id: String,
    /// When the run reached READY, Unix ms.
    pub(crate) started_at_ms: u64,
    /// The run's start count in this boot, from 1.
    pub(crate) run_count: u64,
    pub(crate) exit: Exit,
    /// When the run stopped cleanly, Unix ms (only with `exit` clean).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) stopped_at_ms: Option<u64>,
    /// Set by a start recording this run's recovery, before its append: the journal head then (module doc).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) reconciling_after_seq: Option<u64>,
}

impl Marker {
    /// The boot ID's bytes when the marker is well-formed, else `None` (garbage).
    fn checked_boot(&self) -> Option<[u8; 16]> {
        let well_formed = self.schema == SCHEMA
            && self.run_count >= 1
            && self.started_at_ms >= 1
            && match self.exit {
                Exit::Running => self.stopped_at_ms.is_none(),
                Exit::Clean => self.stopped_at_ms.is_some_and(|s| s >= 1),
            };
        if !well_formed {
            return None;
        }
        crate::mgmt::idempotency::parse_boot_id(&self.boot_id)
    }
}

/// A boot ID in the kernel's text form, lowercase.
pub(crate) fn boot_text(b: &[u8; 16]) -> String {
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// Whether a start in boot `boot` after a run of `prev_boot` that ended with `exit` is a recovery (module doc).
pub(crate) fn is_recovery(prev_boot: &[u8; 16], exit: Exit, boot: &[u8; 16]) -> bool {
    prev_boot == boot || exit == Exit::Running
}

/// The previous run's marker in `dir`, with its boot ID's bytes; `None` when there is none or it cannot be used (an
/// unreadable or garbage marker is logged).
pub(crate) fn read(dir: &Path) -> Option<(Marker, [u8; 16])> {
    let path = dir.join(FILE_NAME);
    let mut buf = Vec::new();
    let read = std::fs::File::open(&path)
        .and_then(|f| f.take(MAX_BYTES.saturating_add(1)).read_to_end(&mut buf));
    match read {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            tracing::warn!(f.path = %path.display(), error = %e, "run marker unreadable; a normal start");
            return None;
        }
    }
    let parsed = u64::try_from(buf.len())
        .is_ok_and(|n| n <= MAX_BYTES)
        .then(|| serde_json::from_slice::<Marker>(&buf).ok())
        .flatten()
        .and_then(|m| m.checked_boot().map(|b| (m, b)));
    if parsed.is_none() {
        tracing::warn!(
            f.path = %path.display(),
            f.bytes = buf.len(),
            "run marker is garbage; a normal start, no recovery record"
        );
    }
    parsed
}

/// Writes `m` to `dir` atomically (module doc).
///
/// # Errors
/// The I/O error of the write; the old marker is then unchanged.
pub(crate) fn write(dir: &Path, m: &Marker) -> std::io::Result<()> {
    let mut v = serde_json::to_vec_pretty(m).map_err(std::io::Error::other)?;
    v.push(b'\n');
    crate::supervision_state::write_atomic(dir, FILE_NAME, &v)
}

/// The `mgt.recovery.reconciled` event of `node` at `occurred_unix_ns` after the run `prev` of boot `prev_boot`.
pub(crate) fn event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    prev: &Marker,
    prev_boot: [u8; 16],
    same_boot: bool,
) -> proto::AuditEvent {
    let scope = proto::TelemetryScope {
        kind: proto::ScopeKind::Node as i32,
        node_id: node.to_vec(),
        ..Default::default()
    };
    let (previous_exit, previous_stopped_at_ms) = match prev.exit {
        Exit::Clean => (1, prev.stopped_at_ms.unwrap_or(0)),
        Exit::Running => (2, 0),
    };
    proto::AuditEvent {
        schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
        event_id: event_id.to_vec(),
        kind_code: MGT_RECOVERY_RECONCILED,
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
                service: SERVICE.into(),
                boot_epoch: 0,
                console_id: Vec::new(),
            })),
        }),
        actor: Some(proto::Actor {
            actor: Some(ActorForm::System(proto::SystemActor {
                service: SERVICE.into(),
            })),
        }),
        target: Some(proto::AuditTarget {
            scope: Some(scope),
            resource_kind: "node".into(),
            resource_id: vec![],
        }),
        action: ACTION_UNROUTED,
        outcome: Some(proto::AuditOutcome {
            outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
        }),
        claim_class: proto::ClaimClass::RuntimeObserved as i32,
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        details: Some(proto::AuditDetails {
            details: Some(Details::MgtRecoveryReconciled(
                proto::MgtRecoveryReconciled {
                    previous_exit,
                    same_boot,
                    previous_boot_id: prev_boot.to_vec(),
                    previous_run_count: prev.run_count,
                    previous_started_at_ms: prev.started_at_ms,
                    previous_stopped_at_ms,
                    session_context: String::new(),
                },
            )),
        }),
        ..Default::default()
    }
}

/// Whether `ev` is the `mgt.recovery.reconciled` record of the run `prev` of boot `prev_boot`.
fn names_run(ev: &proto::AuditEvent, prev: &Marker, prev_boot: &[u8; 16]) -> bool {
    ev.kind_code == MGT_RECOVERY_RECONCILED
        && matches!(
            ev.details.as_ref().and_then(|d| d.details.as_ref()),
            Some(Details::MgtRecoveryReconciled(x))
                if x.previous_boot_id == prev_boot
                    && x.previous_run_count == prev.run_count
                    && x.previous_started_at_ms == prev.started_at_ms
        )
}

/// Whether the journal already holds the record of the run `prev` among the audit records above `after`.
fn already_recorded(
    store: &JournalBootstrapStore,
    after: u64,
    prev: &Marker,
    prev_boot: &[u8; 16],
) -> bool {
    match store.audit_records(Some(after), SEARCH_LIMIT) {
        Ok(r) => r.records.iter().any(|(_, p)| {
            nv_stx_telemetry::audit::decode(p).is_ok_and(|d| names_run(d.event(), prev, prev_boot))
        }),
        Err(e) => {
            tracing::warn!(error = ?e, "recovery: the journal's audit records cannot be read; recording the event");
            false
        }
    }
}

/// Appends the recovery record of the run `prev` (module doc); a failure is logged, never returned.
fn record(
    store: &JournalBootstrapStore,
    node: NodeId,
    dir: &Path,
    prev: &Marker,
    prev_boot: [u8; 16],
    same_boot: bool,
) {
    if let Some(after) = prev.reconciling_after_seq
        && already_recorded(store, after, prev, &prev_boot)
    {
        tracing::info!(
            f.previous_run_count = prev.run_count,
            "recovery: this run's mgt.recovery.reconciled is already in the journal (a start that did not reach READY); \
             not recorded again"
        );
        return;
    }
    // the journal head first: a start that crashes after the append then finds the event above it
    match store.journal_head() {
        Ok(head) => {
            let hint = Marker {
                reconciling_after_seq: Some(head.unwrap_or(0)),
                ..prev.clone()
            };
            if let Err(e) = write(dir, &hint) {
                tracing::warn!(error = %e, "run marker: the reconciling hint was not written");
            }
        }
        Err(e) => {
            tracing::warn!(error = ?e, "run marker: the journal head cannot be read; no reconciling hint")
        }
    }
    let appended = (|| {
        let at = store.now_unix_ns().ok_or("no audit clock")?;
        let id = AuditEventId::generate(&mut OsEntropy(SystemRandom::new()))
            .map_err(|_| "no audit event ID")?;
        let ev = event(
            *id.as_bytes(),
            *node.as_bytes(),
            at,
            prev,
            prev_boot,
            same_boot,
        );
        let bytes =
            nv_stx_telemetry::audit::encode(&ev).map_err(|_| "the codec refused the event")?;
        store
            .append_audit_bytes(&bytes)
            .map_err(|_| "the journal did not persist the event")
    })();
    match appended {
        Ok(()) => tracing::info!(
            f.previous_exit = ?prev.exit,
            f.same_boot = same_boot,
            f.previous_run_count = prev.run_count,
            "recovery: mgt.recovery.reconciled recorded"
        ),
        // the audit failure is visible; recovery is not blocked by it
        Err(why) => tracing::error!(
            f.previous_exit = ?prev.exit,
            f.same_boot = same_boot,
            error = why,
            "recovery: mgt.recovery.reconciled NOT recorded; the start goes on"
        ),
    }
}

/// Now on `store`'s audit clock, in Unix ms (0 past its range: the marker then clamps to 1).
pub(crate) fn unix_ms(store: &JournalBootstrapStore) -> u64 {
    store
        .now_unix_ns()
        .and_then(|ns| u64::try_from(ns / 1_000_000).ok())
        .unwrap_or(0)
}

/// This run's marker state, from [`at_start`] to the stop.
#[derive(Debug)]
pub(crate) struct Run {
    dir: PathBuf,
    boot: [u8; 16],
    run_count: u64,
    started_at_ms: Option<u64>,
}

impl Run {
    /// The marker this run writes with `exit`.
    fn marker(&self, started_at_ms: u64, exit: Exit, stopped_at_ms: Option<u64>) -> Marker {
        Marker {
            schema: SCHEMA.to_owned(),
            boot_id: boot_text(&self.boot),
            started_at_ms,
            run_count: self.run_count,
            exit,
            stopped_at_ms,
            reconciling_after_seq: None,
        }
    }

    /// At READY: writes `exit` running at `now_ms`.
    pub(crate) fn ready(&mut self, now_ms: u64) {
        let now_ms = now_ms.max(1);
        self.started_at_ms = Some(now_ms);
        match write(&self.dir, &self.marker(now_ms, Exit::Running, None)) {
            Ok(()) => tracing::info!(f.run_count = self.run_count, "run marker written (running)"),
            Err(e) => tracing::warn!(error = %e, "run marker not written at READY"),
        }
    }

    /// On the clean stop: writes `exit` clean, stopped at `now_ms`. Nothing before [`Self::ready`].
    pub(crate) fn stopped(&self, now_ms: u64) {
        let Some(started) = self.started_at_ms else {
            return;
        };
        let m = self.marker(started, Exit::Clean, Some(now_ms.max(1)));
        if let Err(e) = write(&self.dir, &m) {
            tracing::warn!(error = %e, "run marker not written at stop; the next start reads an unclean exit");
        }
    }
}

/// At start, before READY: reads the previous run's marker in `dir`, records the recovery when it is one, and returns
/// this run's marker state (module doc). `boot` is this kernel boot's ID; without it there is no marker at all.
pub(crate) fn at_start(
    store: &JournalBootstrapStore,
    node: NodeId,
    dir: &Path,
    boot: Option<[u8; 16]>,
) -> Option<Run> {
    let Some(boot) = boot else {
        tracing::warn!(
            "run marker: the boot ID cannot be read; no run marker and no recovery record"
        );
        return None;
    };
    let prev = read(dir);
    let run_count = match &prev {
        Some((m, b)) if *b == boot => m.run_count.saturating_add(1),
        _ => 1,
    };
    if let Some((m, b)) = prev
        && is_recovery(&b, m.exit, &boot)
    {
        record(store, node, dir, &m, b, b == boot);
    }
    Some(Run {
        dir: dir.to_path_buf(),
        boot,
        run_count,
        started_at_ms: None,
    })
}
