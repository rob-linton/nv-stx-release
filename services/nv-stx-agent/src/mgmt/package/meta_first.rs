//! TPR first install: the first PD member or TiKV store of a node, on `S/service-upgrades` (design note
//! `tpr-first-install-note.md`, XO-accepted 24 November 2026; SEAM-19 §3.19). The route, the release verification and
//! the journal are the roll's (`super::meta_roll`); only the mode is new, and it is inferred, never requested
//! (`ServiceUpgradePlanRequest` is `deny_unknown_fields`).
//!
//! - **Inference** ([`infer`], read by `service_upgrades::tpr_gate` before the store's hold). Five local facts, each
//!   either absent or present ([`Signals`]; a fact that cannot be read counts as present, fail closed): (a) a
//!   `RoleActivation` record of the role, ever; (b) `roles/<role>/` holding an `active` link or a generation; (c) the
//!   member's unit loaded in systemd (anything but `LoadState=not-found` with no `FragmentPath`, so a hand-laid
//!   `/etc/systemd/system` unit counts); (d) an answer of the CP-019 broker; (e) storage's desired
//!   `metadata.pd_endpoints` naming a host that is not a loopback IP. All absent is a first install. (a), (b) and (c)
//!   all present is a live member: today's roll gate decides, unchanged (it reads the broker itself, and a
//!   single-node member's endpoints are loopback by design). Anything else is a mixed state, refused
//!   `ERR_FAILED_PREREQUISITE` before any write, so a node that sees a cluster never forks a new single-member one.
//!   A TiKV first install also needs metadata-pd `active` in the journal and `nv-stx-pd.service` active
//!   ([`pd_ready`]), else `ERR_FAILED_PREREQUISITE`. Without a [`MetaHost`] (a test's store) nothing is inferred and
//!   the roll gate decides, as before.
//! - **Job** ([`run_job`], from `meta_roll::run_job` before its broker read; [`is_first_install`]: a host is attached
//!   and the role has no `RoleActivation` record at or before the job's first `running` record, which the plan's
//!   inference guarantees for a first install only). `InstallRelease` (unchanged), the member's configuration
//!   ([`render`], written before the activation), `activating` journalled, `ActivateGeneration` at expected
//!   generation 0 (the helper's generation-0 data guard applies), `active` journalled, the budget drop-in and a
//!   `UnitControl` restart with a fresh token (`meta_roll::restart_member`), then readiness: the unit stays active for
//!   [`READY_STABLE`] consecutive polls within [`READY_POLLS`] ([`ready`]). No drain: there is no cluster yet. A
//!   restart of the agent resumes from the journalled phase (`meta_roll::phase_of`). Errors: a stale prerequisite
//!   `ERR_FAILED_PREREQUISITE`, a refused activation or restart `DEP_HELPER_REFUSED` (or the helper's code), a member
//!   that does not stay up `DEP_NOT_READY`; no new code.
//! - **Enable** ([`activate_member`], the roll's activation too). The helper enables the member's unit after a
//!   successful activation and answers Executed with `NOT enabled` in its detail when that enable fails (PR A, review
//!   M1). The job then re-asks the same activation, bound to the same `activating` record and expected generation:
//!   the helper reads it as an already-active re-run and enables again. At most [`ENABLE_BACKOFF_MS`]`.len()` re-runs,
//!   waiting 1 s, 4 s and 16 s; then `active` is journalled either way (the generation is committed) and the job ends
//!   activated, its settle record naming the enable status (enabled, or NOT enabled: the member will not return after
//!   a reboot).

use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use nv_stx_config::helper::{ActivationTarget, HelperAction};
use nv_stx_config::role_activation::{self, ActivationState, RoleActivation};
use nv_stx_errors::{dep, err};
use nv_stx_metadata::broker::{self, MetaHealthRequest};
use nv_stx_topology::meta_quorum::MetaRollTarget;
use nv_stx_topology::meta_roll::RollPhase;
use nv_stx_types::topology::ServiceRole;

use super::PackageHost;
use super::roll_safety::{self, PD_UNIT};
use super::service_upgrades::{Job, Step, ask_action, ask_action_detail, name};
use crate::mgmt::role_launch;
use crate::mgmt::search::{BrokerClient, CALL_TIMEOUT};

/// What the helper's detail says when a member's activation committed but its unit was not enabled (PR A, M1).
pub(crate) const NOT_ENABLED: &str = "NOT enabled";
/// The waits before each re-run of an activation whose enable failed: three tries, 1 s, 4 s and 16 s.
pub(crate) const ENABLE_BACKOFF_MS: [u64; 3] = [1_000, 4_000, 16_000];
/// Readiness: the most polls of the member's unit, one every [`READY_POLL_MS`].
pub(crate) const READY_POLLS: u32 = 60;
/// Readiness: the consecutive polls the unit must be seen active.
pub(crate) const READY_STABLE: u32 = 10;
/// Readiness: the wait between polls.
pub(crate) const READY_POLL_MS: u64 = 1_000;

/// One unit as systemd reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct UnitSeen {
    /// Loaded: anything but `LoadState=not-found` with an empty `FragmentPath`.
    pub(crate) loaded: bool,
    /// `ActiveState=active`.
    pub(crate) active: bool,
}

/// The host facts a first install reads and writes beside the journal (the card's: [`CardMetaHost`]).
pub(crate) trait MetaHost: Send + Sync {
    /// Whether `roles/<dir>/` holds an `active` link or a generation.
    ///
    /// # Errors
    /// The directory cannot be read as the helper writes it (the text names why).
    fn role_link(&self, dir: &str) -> Result<bool, String>;
    /// `unit` as systemd reports it.
    ///
    /// # Errors
    /// systemd cannot say (the text names why).
    fn unit(&self, unit: &str) -> Result<UnitSeen, String>;
    /// The parent of the role configuration directories (`/var/lib/nv-stx/services` on a card).
    fn services_root(&self) -> PathBuf;
    /// Waits `ms` (readiness polls, enable back-off).
    fn wait(&self, ms: u64);
    /// Whether `unit` (a compiled member unit name) is enabled now, for the service-upgrade view's `member_enabled`:
    /// `Some(true)` enabled, `Some(false)` any other `is-enabled` word, `None` when it cannot be read within
    /// [`IS_ENABLED_BOUND`]. Read live at each view, never journalled.
    fn unit_enabled(&self, unit: &str) -> Option<bool>;
}

/// The most a view's `systemctl is-enabled` may take; the child is killed after it.
pub(crate) const IS_ENABLED_BOUND: std::time::Duration = std::time::Duration::from_secs(2);

/// `member_enabled` of a `systemctl is-enabled` stdout: `enabled` is `Some(true)`, any other word `Some(false)`,
/// nothing `None`.
pub(crate) fn enabled_word(stdout: &str) -> Option<bool> {
    let word = stdout.lines().next()?.trim();
    (!word.is_empty()).then(|| word == "enabled")
}

/// The one program the view's enable read runs (EX-D0-07 pins it).
const SYSTEMCTL: &str = "/usr/bin/systemctl";

/// `systemctl is-enabled -- <unit>` (fixed argv, cleared environment, no shell), bounded by `bound`: the child is
/// killed and reaped when it runs past it. `None` on a spawn error, a timeout or unreadable output.
fn is_enabled_bounded(unit: &str, bound: std::time::Duration) -> Option<bool> {
    let mut cmd = std::process::Command::new(SYSTEMCTL);
    cmd.args(["is-enabled", "--", unit]);
    let enabled = bounded_word(cmd, bound);
    if enabled.is_none() {
        tracing::warn!(
            f.unit = unit,
            "service upgrade: systemctl is-enabled gave no answer in time; member_enabled unknown"
        );
    }
    enabled
}

/// [`enabled_word`] of `cmd`'s stdout (environment cleared, no stdin, stderr dropped), the child killed and reaped when
/// it runs past `bound`. `None` on a spawn error, a timeout or unreadable output.
pub(crate) fn bounded_word(
    mut cmd: std::process::Command,
    bound: std::time::Duration,
) -> Option<bool> {
    use std::io::Read as _;
    let mut child = cmd
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let deadline = std::time::Instant::now() + bound;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let mut out = String::new();
    // its stdout is one short word: the child has exited, so the pipe reads to its end at once
    child
        .stdout
        .take()?
        .take(256)
        .read_to_string(&mut out)
        .ok()?;
    enabled_word(&out)
}

/// The card's host facts: `roles/` through `crate::release::role_state`, systemd through the footprint's
/// `systemctl show` (fixed argv, cleared environment).
pub(crate) struct CardMetaHost;

impl MetaHost for CardMetaHost {
    fn role_link(&self, dir: &str) -> Result<bool, String> {
        use crate::mgmt::kms_launch::RoleDisk as _;
        let dir: &'static str = match dir {
            "metadata-pd" => "metadata-pd",
            "metadata-tikv" => "metadata-tikv",
            other => return Err(format!("{other} is not a metadata role directory")),
        };
        let (link, generation) = crate::mgmt::kms_launch::CardRoles::production(dir).observe()?;
        Ok(link.is_some() || generation != 0)
    }

    fn unit(&self, unit: &str) -> Result<UnitSeen, String> {
        use crate::footprint::FootprintSources as _;
        let out = crate::footprint::HostSources
            .systemctl_show(unit, &["LoadState", "ActiveState", "FragmentPath"])
            .map_err(|e| format!("systemctl show {unit}: {e}"))?;
        unit_seen(&out).ok_or_else(|| format!("systemctl show {unit} did not parse"))
    }

    fn services_root(&self) -> PathBuf {
        PathBuf::from("/var/lib/nv-stx/services")
    }

    fn wait(&self, ms: u64) {
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }

    fn unit_enabled(&self, unit: &str) -> Option<bool> {
        is_enabled_bounded(unit, IS_ENABLED_BOUND)
    }
}

/// [`UnitSeen`] of a `systemctl show -p LoadState,ActiveState,FragmentPath` reply; `None` when a property is missing
/// or repeated.
pub(crate) fn unit_seen(out: &str) -> Option<UnitSeen> {
    let (mut load, mut active, mut fragment) = (None, None, None);
    for line in out.lines().filter(|l| !l.is_empty()) {
        let (k, v) = line.split_once('=')?;
        let slot = match k {
            "LoadState" => &mut load,
            "ActiveState" => &mut active,
            "FragmentPath" => &mut fragment,
            _ => continue,
        };
        if slot.replace(v).is_some() {
            return None;
        }
    }
    // every property must be present: a short reply is no reply
    let (load, active, fragment) = (load?, active?, fragment?);
    Some(UnitSeen {
        loaded: load != "not-found" || !fragment.is_empty(),
        active: active == "active",
    })
}

/// The five existing-install signals of one role (module doc, "Inference"): `Some(evidence)` when present.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Signals {
    /// (a) a `RoleActivation` record of the role.
    pub(crate) activation: Option<String>,
    /// (b) `roles/<role>/`.
    pub(crate) link: Option<String>,
    /// (c) the member's unit loaded.
    pub(crate) unit: Option<String>,
    /// (d) a CP-019 broker answer.
    pub(crate) broker: Option<String>,
    /// (e) storage's desired `metadata.pd_endpoints` beyond loopback.
    pub(crate) endpoints: Option<String>,
}

/// What the signals say.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Inferred {
    /// Every signal absent.
    FirstInstall,
    /// (a), (b) and (c) present: the roll gate decides.
    LiveMember,
    /// Anything else; the text names the present signals.
    Mixed(String),
}

/// The mode of `s` (module doc, "Inference").
pub(crate) fn infer(s: &Signals) -> Inferred {
    let named = [
        ("(a) role activation", &s.activation),
        ("(b) roles link", &s.link),
        ("(c) unit loaded", &s.unit),
        ("(d) broker answer", &s.broker),
        ("(e) pd_endpoints", &s.endpoints),
    ];
    if named.iter().all(|(_, v)| v.is_none()) {
        return Inferred::FirstInstall;
    }
    if s.activation.is_some() && s.link.is_some() && s.unit.is_some() {
        return Inferred::LiveMember;
    }
    let present: Vec<String> = named
        .iter()
        .filter_map(|(n, v)| v.as_ref().map(|e| format!("{n}: {e}")))
        .collect();
    Inferred::Mixed(format!(
        "some existing-install signals are present and others absent ({})",
        present.join("; ")
    ))
}

/// The roles/ and services/ directory name of a metadata role.
const fn role_dir(target: MetaRollTarget) -> &'static str {
    match target {
        MetaRollTarget::Pd => "metadata-pd",
        MetaRollTarget::Tikv => "metadata-tikv",
    }
}

/// The member unit of a target.
const fn unit_of(target: MetaRollTarget) -> &'static str {
    match target {
        MetaRollTarget::Pd => PD_UNIT,
        MetaRollTarget::Tikv => roll_safety::TIKV_UNIT,
    }
}

/// (a): the role's `RoleActivation` records in the journal.
fn activation_signal(p: &PackageHost, role: ServiceRole) -> Option<String> {
    match p.install_txn(|t| Ok(role_launch::fold(&*t.journal, role))) {
        Ok(Ok(None)) => None,
        Ok(Ok(Some(f))) => Some(format!(
            "last record seq {} is {}",
            f.last.seq,
            f.last.record.state.name()
        )),
        Ok(Err(why)) => Some(format!("the journal does not fold: {why}")),
        Err(c) => Some(format!("the host journal: {}", c.name().unwrap_or("?"))),
    }
}

/// (e): storage's desired `metadata.pd_endpoints` naming any host that is not a loopback IP (a DNS name counts).
fn endpoints_signal(p: &PackageHost) -> Option<String> {
    let doc = p.install_txn(|t| {
        Ok(crate::mgmt::desired_config::applied_document(
            t.journal.frames(),
        ))
    });
    let applied = match doc {
        Ok(Ok(a)) => a,
        Ok(Err(why)) => return Some(format!("the desired configuration history: {why}")),
        Err(c) => return Some(format!("the host journal: {}", c.name().unwrap_or("?"))),
    };
    let values = applied
        .as_ref()
        .and_then(|a| a.document.values_for(crate::mgmt::desired_config::STORAGE))?;
    let endpoints = values.get("metadata")?.get("pd_endpoints")?;
    let Some(list) = endpoints.as_array() else {
        return Some("metadata.pd_endpoints is not a list".into());
    };
    let remote: Vec<String> = list
        .iter()
        .filter(|e| {
            e.as_str()
                .and_then(roll_safety::host_ip)
                .is_none_or(|ip| !ip.is_loopback())
        })
        .map(ToString::to_string)
        .collect();
    (!remote.is_empty()).then(|| format!("storage names PD at {}", remote.join(", ")))
}

/// (d): any answer of the CP-019 broker to a meta-health read (no client, or no answer, is absent).
fn broker_signal(client: Option<&dyn BrokerClient>) -> Option<String> {
    let client = client?;
    let request = broker::encode_meta_health_request(&MetaHealthRequest::default());
    client
        .call_within(&request, CALL_TIMEOUT)
        .ok()
        .map(|_| "the CP-019 broker answered a meta-health read".to_owned())
}

/// (b) and (c) from `host` (blocking).
fn host_signals(host: &dyn MetaHost, target: MetaRollTarget) -> (Option<String>, Option<String>) {
    let dir = role_dir(target);
    let link = match host.role_link(dir) {
        Ok(false) => None,
        Ok(true) => Some(format!("roles/{dir} holds an active link or a generation")),
        Err(why) => Some(format!("roles/{dir} cannot be read: {why}")),
    };
    let unit = unit_of(target);
    let loaded = match host.unit(unit) {
        Ok(UnitSeen { loaded: false, .. }) => None,
        Ok(_) => Some(format!("{unit} is loaded")),
        Err(why) => Some(why),
    };
    (link, loaded)
}

/// The signals of `target` on this node: the journal's here, the host's and the broker's on a blocking thread.
pub(crate) async fn signals(
    p: &PackageHost,
    host: std::sync::Arc<dyn MetaHost>,
    target: MetaRollTarget,
) -> Signals {
    let activation = activation_signal(p, super::meta_roll::role_of(target));
    let endpoints = endpoints_signal(p);
    let broker = p.broker();
    let (link, unit, answered) = tokio::task::spawn_blocking(move || {
        let (link, unit) = host_signals(host.as_ref(), target);
        (link, unit, broker_signal(broker.as_deref()))
    })
    .await
    .unwrap_or_else(|e| {
        let why = format!("the signals' thread failed: {e}");
        (Some(why.clone()), Some(why.clone()), Some(why))
    });
    Signals {
        activation,
        link,
        unit,
        broker: answered,
        endpoints,
    }
}

/// A TiKV first install's prerequisite (module doc): metadata-pd `active` in the journal and `nv-stx-pd.service`
/// active. Blocking (asks systemd).
///
/// # Errors
/// Either is not so (the text names which).
pub(crate) fn pd_ready(p: &PackageHost, host: &dyn MetaHost) -> Result<(), String> {
    let pd = p
        .install_txn(|t| Ok(role_launch::fold(&*t.journal, ServiceRole::MetadataPd)))
        .map_err(|c| format!("the host journal: {}", c.name().unwrap_or("?")))??;
    if pd.is_none_or(|f| f.last.record.state != ActivationState::Active) {
        return Err("metadata-pd is not active in the journal: PD is installed first".into());
    }
    match host.unit(PD_UNIT)? {
        UnitSeen { active: true, .. } => Ok(()),
        _ => Err(format!("{PD_UNIT} is not active")),
    }
}

/// Whether `job` of `role` is a first install's (module doc, "Job").
///
/// # Errors
/// The journal cannot be read, or a record of the role does not decode.
pub(super) fn is_first_install(
    p: &PackageHost,
    job: &Job,
    role: ServiceRole,
) -> Result<bool, String> {
    if p.meta_host().is_none() {
        return Ok(false);
    }
    p.install_txn(|t| {
        let mut before = false;
        for f in t.journal.frames() {
            if f.seq > job.since || f.record_type != role_activation::RECORD_TYPE {
                continue;
            }
            let r = role_activation::decode(&f.payload, f.payload_version)
                .map_err(|_| err::ERR_INTERNAL)?;
            before |= r.role == role;
        }
        Ok(!before)
    })
    .map_err(|c| format!("the host journal: {}", c.name().unwrap_or("?")))
}

/// What a member's activation came to ([`activate_member`]).
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Activated {
    /// `active` journalled at `seq`; `enable` names the unit's enable status.
    Active { seq: u64, enable: String },
    /// Refused, `failed` journalled; the code.
    Refused(String),
    /// The outcome is unknown: `activating` stands for the next start.
    Unknown(String),
}

/// `ActivateGeneration` of `role` bound to the journalled `boundary` (seq, record, expected generation), then the
/// enable status (module doc, "Enable"), then `active` (or `failed`) journalled. `wait` sleeps before each re-run.
pub(super) fn activate_member(
    p: &PackageHost,
    job: &Job,
    role: ServiceRole,
    boundary: &(u64, RoleActivation, u64),
    wait: &dyn Fn(u64),
) -> Activated {
    let (seq, record, expected) = boundary;
    let action = HelperAction::ActivateGeneration {
        target: ActivationTarget::Role(role),
        artifact: job.artifact,
        generation: *expected,
    };
    let append = |state: ActivationState| -> Result<u64, String> {
        p.install_txn(|t| {
            Ok(role_launch::append(
                t.journal,
                &role_launch::with_state(record, state),
            ))
        })
        .map_err(|c| format!("the host journal: {}", c.name().unwrap_or("?")))?
    };
    let id = job.upgrade_id.to_text();
    let (step, mut detail) = ask_action_detail(p, job, *seq, action.clone());
    match step {
        Step::Executed | Step::Activated(_) => {}
        Step::Refused(code) => {
            return match append(ActivationState::Failed) {
                Ok(_) => Activated::Refused(code),
                Err(why) => Activated::Unknown(format!(
                    "refused ({code}), but failed was not journalled: {why}"
                )),
            };
        }
        Step::Unknown => return Activated::Unknown("no helper result in time".into()),
    }
    // the generation is committed: an enable that failed is re-run through the same activation, bounded
    let mut tries = 1;
    for ms in ENABLE_BACKOFF_MS {
        if !detail.contains(NOT_ENABLED) {
            break;
        }
        tracing::warn!(f.upgrade_id = %id, f.tries = tries, f.wait_ms = ms, f.detail = %detail,
            "service upgrade: the member is active but its unit was not enabled; the activation is re-run to enable it");
        wait(ms);
        tries += 1;
        detail = match ask_action_detail(p, job, *seq, action.clone()) {
            (Step::Executed, d) => d,
            (other, _) => format!("{NOT_ENABLED}: the re-run was not executed ({other:?})"),
        };
    }
    let enable = if detail.contains(NOT_ENABLED) {
        tracing::error!(f.upgrade_id = %id, f.tries = tries, f.detail = %detail,
            "service upgrade: the member is active, but its unit is not enabled: it will not return after a reboot");
        format!("{NOT_ENABLED} after {tries} tries: the member will not return after a reboot")
    } else if tries > 1 {
        format!("enabled after {tries} tries")
    } else {
        "enabled".to_owned()
    };
    match append(ActivationState::Active) {
        Ok(seq) => Activated::Active { seq, enable },
        Err(why) => Activated::Unknown(format!("activated, but active was not journalled: {why}")),
    }
}

/// The member configuration file name and its bytes (module doc): a compiled single-member PD or TiKV on 127.0.0.1,
/// with no `[security]` section.
///
/// q40 (XO): loopback plaintext, development grade; storage reaches it with `tikv_link = loopback-plaintext`. The
/// data directories are the helper-owned `/var/lib/nv-stx/pd` and `/var/lib/nv-stx/tikv` (XO ruling; never a
/// configured path). Reboot ordering (PR A review M2): the units carry no `RequiresMountsFor=`, as their data is on
/// `/var/lib`; a bind mount onto `/var/lib/nv-stx/{pd,tikv}` (the owed fsp01 MINOR line) must add its own mount
/// ordering. The ports are the ones storage's loopback `pd_endpoints` (`127.0.0.1:2379`) and the bed renderings use.
pub(crate) fn render(target: MetaRollTarget) -> (&'static str, &'static str) {
    match target {
        MetaRollTarget::Pd => ("pd.toml", PD_TOML),
        MetaRollTarget::Tikv => ("tikv.toml", TIKV_TOML),
    }
}

const PD_TOML: &str = r#"# Rendered by nv-stx-agent (TPR first install): a single-member PD on loopback, plaintext (q40, development grade).
name = "nv-stx-pd"
data-dir = "/var/lib/nv-stx/pd"
client-urls = "http://127.0.0.1:2379"
peer-urls = "http://127.0.0.1:2380"
initial-cluster = "nv-stx-pd=http://127.0.0.1:2380"
quota-backend-bytes = "1GiB"

[replication]
max-replicas = 1
"#;

const TIKV_TOML: &str = r#"# Rendered by nv-stx-agent (TPR first install): a single TiKV store on loopback, plaintext (q40, development grade).
memory-usage-limit = "1GiB"

[server]
addr = "127.0.0.1:20160"
status-addr = "127.0.0.1:20180"
grpc-concurrency = 5
end-point-memory-quota = "128MiB"

[pd]
endpoints = ["127.0.0.1:2379"]

[storage]
data-dir = "/var/lib/nv-stx/tikv"
reserve-space = "1GiB"
reserve-raft-space = "512MiB"
scheduler-worker-pool-size = 4

[storage.block-cache]
capacity = "256MiB"

[readpool.unified]
max-thread-count = 2

[rocksdb]
max-open-files = 4096
max-total-wal-size = "512MiB"

[raftdb]
max-open-files = 4096

[raft-engine]
enable = true
memory-limit = "256MiB"

[log-backup]
enable = false
"#;

/// Writes `bytes` as `<dir>/<name>`, 0440 (the directory's setgid group, `nvstx-tikv`, reads it): a temporary name,
/// `fsync`, rename, directory `fsync`. The same bytes already there are left as they are. `dir` is never created here
/// (the release's tmpfiles fragment creates it).
///
/// # Errors
/// Any I/O failure (the text names the path).
pub(crate) fn write_config(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), String> {
    let path = dir.join(name);
    let shown = |e: std::io::Error| format!("{}: {e}", path.display());
    if std::fs::read(&path).is_ok_and(|b| b == bytes) {
        return Ok(());
    }
    let tmp = dir.join(format!(".{name}.tmp"));
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(shown(e)),
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o440)
        .open(&tmp)
        .map_err(shown)?;
    // never left to the agent's UMask=0077
    f.set_permissions(std::fs::Permissions::from_mode(0o440))
        .map_err(shown)?;
    f.write_all(bytes).map_err(shown)?;
    f.sync_all().map_err(shown)?;
    drop(f);
    std::fs::rename(&tmp, &path).map_err(shown)?;
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(shown)
}

/// Readiness (module doc): `unit` seen active at [`READY_STABLE`] consecutive polls within [`READY_POLLS`].
///
/// # Errors
/// It was not (the text names the last state seen).
pub(crate) fn ready(host: &dyn MetaHost, unit: &str) -> Result<(), String> {
    let mut stable = 0;
    let mut last = String::from("not read");
    for i in 0..READY_POLLS {
        if i > 0 {
            host.wait(READY_POLL_MS);
        }
        match host.unit(unit) {
            Ok(UnitSeen { active: true, .. }) => {
                stable += 1;
                if stable >= READY_STABLE {
                    return Ok(());
                }
            }
            Ok(s) => {
                stable = 0;
                last = format!("{s:?}");
            }
            Err(why) => {
                stable = 0;
                last = why;
            }
        }
    }
    Err(format!(
        "{unit} did not stay active for {READY_STABLE} polls within {READY_POLLS} (last: {last})"
    ))
}

/// The q40 warning, once per process.
static Q40: std::sync::Once = std::sync::Once::new();

/// A first install's job (module doc, "Job"); `unit` is `target`'s member unit.
pub(super) fn run_job(
    p: &PackageHost,
    job: &Job,
    role: ServiceRole,
    target: MetaRollTarget,
    unit: &'static str,
) -> Step {
    let id = job.upgrade_id.to_text();
    let refused = |code, why: &str| {
        tracing::warn!(f.upgrade_id = %id, role = ?role, reason = %why,
            "service upgrade: the metadata member's first install is refused");
        Step::Refused(name(code))
    };
    let Some(host) = p.meta_host() else {
        return refused(err::ERR_FAILED_PREREQUISITE, "no host facts are attached");
    };
    let stood = match super::meta_roll::phase_of(p, job, role) {
        Ok(s) => s,
        Err(why) => return refused(err::ERR_FAILED_PREREQUISITE, &why),
    };
    let boundary = match stood.phase {
        RollPhase::Planned => {
            // the facts again, before anything is installed: no link; the unit not yet loaded (on a resume our own
            // InstallRelease may have laid it); for TiKV, PD active
            let (link, loaded) = host_signals(host.as_ref(), target);
            if let Some(why) = link.or(loaded.filter(|_| !job.resumed)) {
                return refused(err::ERR_FAILED_PREREQUISITE, &why);
            }
            if target == MetaRollTarget::Tikv
                && let Err(why) = pd_ready(p, host.as_ref())
            {
                return refused(err::ERR_FAILED_PREREQUISITE, &why);
            }
            let installed = ask_action(
                p,
                job,
                job.seq,
                HelperAction::InstallRelease {
                    artifact: job.artifact,
                },
            );
            if installed != Step::Executed {
                return installed;
            }
            None
        }
        RollPhase::Activating => stood.boundary,
        RollPhase::Active => None,
        RollPhase::ActivationFailed => {
            return refused(dep::DEP_HELPER_REFUSED, "the member's activation failed");
        }
    };
    // the configuration before the activation, and again on a resume (the same bytes are left as they are)
    let (file, bytes) = render(target);
    Q40.call_once(|| {
        tracing::warn!(f.upgrade_id = %id,
            "service upgrade: the first metadata member is configured loopback plaintext with no [security] (q40): development grade");
    });
    if let Err(why) = write_config(
        &host.services_root().join(role_dir(target)),
        file,
        bytes.as_bytes(),
    ) {
        return refused(err::ERR_FAILED_PREREQUISITE, &why);
    }
    let (active, enable) = if stood.phase == RollPhase::Active {
        let Some(seq) = stood.active else {
            return refused(err::ERR_FAILED_PREREQUISITE, "no journalled active record");
        };
        (seq, None)
    } else {
        let boundary = match boundary {
            Some(b) => b,
            None => {
                let planned = p
                    .install_txn(|t| {
                        Ok(role_launch::plan_activation(t.journal, role, job.artifact))
                    })
                    .map_err(|c| format!("the host journal: {}", c.name().unwrap_or("?")));
                match planned {
                    Ok(Ok(pl)) if pl.expected == 0 => (pl.seq, pl.record, 0),
                    Ok(Ok(pl)) => {
                        return refused(
                            err::ERR_FAILED_PREREQUISITE,
                            &format!("the role stands at generation {}, not 0", pl.expected),
                        );
                    }
                    Ok(Err(why)) | Err(why) => {
                        tracing::warn!(f.upgrade_id = %id, reason = %why, "service upgrade: the boundary was not journalled");
                        return Step::Refused(name(err::ERR_INTERNAL));
                    }
                }
            }
        };
        let wait = |ms| host.wait(ms);
        match activate_member(p, job, role, &boundary, &wait) {
            Activated::Active { seq, enable } => (seq, Some(enable)),
            Activated::Refused(code) => {
                tracing::warn!(f.upgrade_id = %id, f.code = %code, "service upgrade: the first activation was refused; failed journalled");
                return Step::Refused(code);
            }
            Activated::Unknown(why) => {
                tracing::error!(f.upgrade_id = %id, reason = %why, "service upgrade: the first activation is unsettled; the next agent start resumes it");
                return Step::Unknown;
            }
        }
    };
    if let Err(why) = super::meta_roll::restart_member(p, job, unit, active) {
        return refused(dep::DEP_HELPER_REFUSED, &why);
    }
    if let Err(why) = ready(host.as_ref(), unit) {
        return refused(dep::DEP_NOT_READY, &why);
    }
    tracing::info!(f.upgrade_id = %id, f.unit = unit, "service upgrade: the first metadata member is activated, started and stayed up");
    enable.map_or(Step::Executed, Step::Activated)
}

#[cfg(test)]
mod tests;
