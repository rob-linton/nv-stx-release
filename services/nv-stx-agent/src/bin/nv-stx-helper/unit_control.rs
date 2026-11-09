//! `nv-stx-helper drain-queue --queue /run/nv-stx/helper/queue`: the helper's `UnitControl` verb (SEAM-19 §3.6,
//! S1.18 slice 2a, nv-stx-59's rulings (1)-(3) and R-D).
//!
//! One run:
//! 1. takes one request and consumes the queue first (`queue.rs`);
//! 2. parses it ([`HelperRequest`]): the file must be `<request_id>.json`;
//! 3. a `request_id` in the done ring gets its recorded result written again, and nothing runs;
//! 4. authorizes it by the interim rule ([`authorize`]); anything else is refused with `DEP_HELPER_REFUSED`, the cause
//!    named in the result, and no systemctl call. `Stop` needs only the exact unit and a valid request (ruling (b));
//!    `Start` also needs hosted, the admitted release, the persisted epoch and the instance's service account
//!    (ruling (a): in the compiled table, present in `/etc/passwd` and `/etc/group`, uid and gid not 0);
//! 5. acts: `Start` writes the socket and service drop-ins (the service's carries `User=` and `Group=`), then
//!    `systemctl daemon-reload` and `systemctl start nv-stx-provider@cp-023.socket`; `Stop` runs
//!    `systemctl stop nv-stx-provider@cp-023.socket` then `systemctl stop nv-stx-provider@cp-023.service`, and writes
//!    no drop-in (the existing ones stay; the next `Start` rewrites them);
//! 6. writes `results/<request_id>.json` and records the request in the done ring (refusals too, so a re-delivered
//!    request returns the same refusal).
//!
//! Steps 4-5 dispatch on the verb: `unit_control` as above; `install_release` and `activate_generation` (S1.7) check
//! the persisted epoch ([`EpochSource`]; `DEP_MODE_EPOCH_STALE` when it differs, and production fails closed until
//! the host-journal reader exists) and then run the writer in `install.rs`. Steps 1-3 and 6 are shared.
//!
//! systemctl is `/usr/bin/systemctl` with a fixed argv, a cleared environment, stdin `/dev/null` and no shell, behind
//! the [`Systemctl`] port. Nothing in a drop-in comes from the request.

use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::time::Duration;

use nv_stx_config::bootstrap::{
    INTERIM_CP023_SOCKET_GROUP, INTERIM_CP023_SOCKET_USER, INTERIM_UNIT_CONTROL_INSTANCE,
    INTERIM_UNIT_CONTROL_UNIT, MAX_BOOTSTRAP_BYTES, NodeBootstrap,
    interim_provider_service_account,
};
use nv_stx_config::helper::{
    ActivationTarget, HelperAction, HelperRequest, HelperResult, Outcome, UnitOp,
};
use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::generation::DevelopmentEpoch;
use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;

use crate::accounts::{self, AgentIds};
use crate::fsview::{self, Kind};
use crate::install::{self, InstallPorts, NoFailpoints, Owners};
use crate::prepare::{ChildStatus, MAX_ACCOUNT_FILE_BYTES, run_bounded};
use crate::queue::{self, HELPER_REL, Refusal, Taken, errno};
use crate::release::{self, CARD_STATE, CP023, ReleaseRoot};

/// systemctl, by absolute path.
pub(crate) const SYSTEMCTL: &str = "/usr/bin/systemctl";

/// The service unit the socket activates.
pub(crate) const CP023_SERVICE: &str = "nv-stx-provider@cp-023.service";

/// The runtime unit directory the drop-ins go beside (SEAM-19 §3.9: `/usr/local/lib/systemd/system/<unit>.d/`).
const UNIT_DIR_REL: &str = "usr/local/lib/systemd/system";

/// The drop-in file name (§3.9).
pub(crate) const DROPIN: &str = "50-nv-stx.conf";

/// The node bootstrap file, relative to `/`.
const NODE_TOML_REL: &str = "etc/nv-stx/node.toml";

const SYSTEMCTL_TIMEOUT: Duration = Duration::from_secs(60);

/// The code of a request bound to an epoch that is no longer the persisted one (InstallRelease, ActivateGeneration).
pub(crate) const MODE_EPOCH_STALE: &str = "DEP_MODE_EPOCH_STALE";

/// The fixed systemctl calls; nothing else is ever run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Call {
    DaemonReload,
    StartSocket,
    StopSocket,
    StopService,
}

impl Call {
    /// The argv, program first.
    pub(crate) const fn argv(self) -> &'static [&'static str] {
        match self {
            Self::DaemonReload => &[SYSTEMCTL, "daemon-reload"],
            Self::StartSocket => &[SYSTEMCTL, "start", INTERIM_UNIT_CONTROL_UNIT],
            Self::StopSocket => &[SYSTEMCTL, "stop", INTERIM_UNIT_CONTROL_UNIT],
            Self::StopService => &[SYSTEMCTL, "stop", CP023_SERVICE],
        }
    }
}

/// Runs systemctl. Production runs the fixed argv; tests record the calls.
pub(crate) trait Systemctl {
    fn run(&mut self, call: Call) -> Result<ChildStatus, Refusal>;
}

/// The persisted development epoch.
pub(crate) trait EpochSource {
    fn persisted(&mut self) -> Result<DevelopmentEpoch, Refusal>;
}

/// The real systemctl.
pub(crate) struct SystemSystemctl;

impl Systemctl for SystemSystemctl {
    fn run(&mut self, call: Call) -> Result<ChildStatus, Refusal> {
        // INV-DEP-34 helper: a fixed argv by absolute path, env_clear, stdin /dev/null, no shell
        run_bounded(call.argv(), SYSTEMCTL_TIMEOUT)
            .map(|o| o.status)
            .map_err(|e| Refusal::transient(format!("systemctl: {e:?}")))
    }
}

/// The production epoch source. The persisted epoch lives in the host journal's `0x8050` records, and the helper has
/// no read-only host-journal reader yet (the agent's reader is its journal module, which the helper does not link):
/// until one exists it fails closed, so no `UnitControl` passes the epoch check on a card.
pub(crate) struct JournalEpoch;

impl EpochSource for JournalEpoch {
    fn persisted(&mut self) -> Result<DevelopmentEpoch, Refusal> {
        Err(Refusal::refused(
            "the persisted development epoch cannot be read by the helper yet (host-journal reader owed)",
        ))
    }
}

/// The filesystem beneath `root` (`/` in production) and its owners.
pub(crate) struct Host {
    pub(crate) root: OwnedFd,
    pub(crate) root_path: PathBuf,
    pub(crate) root_uid: u32,
    /// Root's group, the group every installed release file gets (0 on a card).
    pub(crate) root_gid: u32,
    /// The agent's account, or why it could not be trusted: the queue is drained either way.
    pub(crate) agent: Result<AgentIds, Refusal>,
}

impl Host {
    /// The only production constructor: `/`, root as uid 0, the agent as `/etc/passwd` and `/etc/group` say.
    pub(crate) fn system() -> Result<Self, Refusal> {
        let root = rustix::fs::open(
            "/",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| errno("open /", e))?;
        let agent = agent_ids(&root, 0);
        Ok(Self {
            root,
            root_path: PathBuf::from("/"),
            root_uid: 0,
            root_gid: 0,
            agent,
        })
    }
}

/// `/etc/passwd` and `/etc/group`, parsed (root-owned, not group- or other-writable).
fn account_files(
    root: &OwnedFd,
    root_uid: u32,
) -> Result<(Vec<accounts::PasswdEntry>, Vec<accounts::GroupEntry>), Refusal> {
    let read = |rel: &str| -> Result<String, Refusal> {
        let fd = fsview::open_file(root, rel).map_err(|e| errno(rel, e))?;
        let m = fsview::meta(&fd).map_err(|e| errno(rel, e))?;
        if m.kind != Kind::Regular
            || m.uid != root_uid
            || m.group_writable()
            || m.other_writable()
            || m.size > MAX_ACCOUNT_FILE_BYTES
        {
            return Err(Refusal::refused(format!("/{rel} is not trusted")));
        }
        let b = fsview::read_bounded(fd, MAX_ACCOUNT_FILE_BYTES).map_err(|e| errno(rel, e))?;
        String::from_utf8(b).map_err(|_| Refusal::refused(format!("/{rel} is not UTF-8")))
    };
    let passwd =
        accounts::parse_passwd(&read("etc/passwd")?).map_err(|e| Refusal::refused(e.rule))?;
    let group = accounts::parse_group(&read("etc/group")?).map_err(|e| Refusal::refused(e.rule))?;
    Ok((passwd, group))
}

/// `nvstx-agent`'s uid and gid from `/etc/passwd` and `/etc/group` (root-owned, not group- or other-writable).
pub(crate) fn agent_ids(root: &OwnedFd, root_uid: u32) -> Result<AgentIds, Refusal> {
    let (passwd, group) = account_files(root, root_uid)?;
    accounts::check(&passwd, &group).map_err(|e| Refusal::refused(e.rule))
}

/// A provider instance's service account for its drop-in's `User=` and `Group=` (nv-stx-59's ruling (a)): only from
/// the compiled table keyed on the exact instance, and only when `/etc/passwd` and `/etc/group` hold it with a uid and
/// gids other than 0.
pub(crate) fn service_account(
    root: &OwnedFd,
    root_uid: u32,
    instance: &str,
) -> Result<(&'static str, &'static str), Refusal> {
    // SEAM-19 INV-DEP-34: the account comes from a compiled table, never from %i or the request
    let Some((user, group)) = interim_provider_service_account(instance) else {
        return Err(Refusal::refused(format!(
            "provider instance {instance} has no service account in the compiled table"
        )));
    };
    let (passwd, groups) = account_files(root, root_uid)?;
    accounts::service_account(&passwd, &groups, user, group).map_err(|e| {
        Refusal::refused(format!(
            "service account {user}:{group} is not usable: {}",
            e.rule
        ))
    })?;
    Ok((user, group))
}

/// What a run did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Done {
    /// The queue held no request.
    Idle,
    /// The request ran.
    Executed,
    /// The request was a duplicate: its recorded result was written again and nothing ran.
    Duplicate,
}

/// What an authorized request does, with the values the helper derived itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Plan {
    Start {
        release: ArtifactDigest,
        host_uid: u32,
        /// The service drop-in's `User=`, from the compiled table.
        user: &'static str,
        /// The service drop-in's `Group=`, from the compiled table.
        group: &'static str,
    },
    Stop,
}

/// Whether `[providers] hosted` in the root-owned `/etc/nv-stx/node.toml` names CP-023.
fn hosted(h: &Host) -> Result<bool, Refusal> {
    let fd = fsview::open_file(&h.root, NODE_TOML_REL).map_err(|e| match e {
        Errno::NOENT => Refusal::refused("/etc/nv-stx/node.toml is missing"),
        e => errno("/etc/nv-stx/node.toml", e),
    })?;
    let m = fsview::meta(&fd).map_err(|e| errno("/etc/nv-stx/node.toml", e))?;
    if m.kind != Kind::Regular
        || m.uid != h.root_uid
        || m.group_writable()
        || m.other_writable()
        || m.size > MAX_BOOTSTRAP_BYTES
    {
        return Err(Refusal::refused("/etc/nv-stx/node.toml is not trusted"));
    }
    let b = fsview::read_bounded(fd, MAX_BOOTSTRAP_BYTES)
        .map_err(|e| errno("/etc/nv-stx/node.toml", e))?;
    let text =
        String::from_utf8(b).map_err(|_| Refusal::refused("/etc/nv-stx/node.toml is not UTF-8"))?;
    let node = NodeBootstrap::parse(&text)
        .map_err(|e| Refusal::refused(format!("/etc/nv-stx/node.toml: {e}")))?;
    Ok(node.providers.hosts(INTERIM_UNIT_CONTROL_INSTANCE))
}

/// The admitted release of CP-023 (R-D; `release.rs`). The one source of both the `expected_release` comparison and
/// the drop-in's `NVSTX_PROVIDER_RELEASE_DIGEST`.
pub(crate) fn admitted_release(h: &Host) -> Result<ArtifactDigest, Refusal> {
    release::admitted_release(
        &ReleaseRoot {
            root: &h.root,
            root_path: &h.root_path,
            state: &CARD_STATE,
            owner_uid: h.root_uid,
        },
        CP023,
    )
    .map_err(|e| Refusal::refused(format!("cp-023 has no admitted release: {e}")))
}

/// The interim authority (nv-stx-59's rulings (2), (a) and (b)): every condition must hold, or the request is refused
/// naming the first that does not. `Stop` needs only the exact unit and a valid request: it does not check hosted, the
/// release or the epoch, so a provider can always be stopped.
pub(crate) fn authorize(
    h: &Host,
    agent: &AgentIds,
    req: &HelperRequest,
    epoch: &mut dyn EpochSource,
) -> Result<Plan, Refusal> {
    let HelperAction::UnitControl {
        unit,
        op,
        expected_release,
        instance_token,
    } = &req.action
    else {
        return Err(Refusal::refused(
            "the request is not a unit_control request",
        ));
    };
    // INV-DEP-34 helper (interim): exactly one unit, Start or Stop only, no instance token
    if unit.as_str() != INTERIM_UNIT_CONTROL_UNIT {
        return Err(Refusal::refused(format!(
            "unit {} is not {INTERIM_UNIT_CONTROL_UNIT}",
            unit.as_str()
        )));
    }
    if !matches!(op, UnitOp::Start | UnitOp::Stop) {
        return Err(Refusal::refused(format!(
            "op {} is not start or stop",
            op.as_str()
        )));
    }
    if instance_token.is_some() {
        return Err(Refusal::refused(
            "an instance_token is not accepted for a provider socket",
        ));
    }
    if matches!(op, UnitOp::Stop) {
        return Ok(Plan::Stop);
    }
    if !hosted(h)? {
        return Err(Refusal::refused(
            "cp-023 is not in [providers] hosted of /etc/nv-stx/node.toml",
        ));
    }
    let release = admitted_release(h)?;
    if *expected_release != release {
        return Err(Refusal::refused(format!(
            "expected_release is not the admitted release {release}"
        )));
    }
    // INV-DEP-34 helper: a stale expected_development_epoch is refused
    let persisted = epoch.persisted()?;
    if persisted != req.expected_development_epoch {
        return Err(Refusal::refused(format!(
            "expected_development_epoch {} is not the persisted epoch {}",
            req.expected_development_epoch.get(),
            persisted.get()
        )));
    }
    let (user, group) = service_account(&h.root, h.root_uid, INTERIM_UNIT_CONTROL_INSTANCE)?;
    Ok(Plan::Start {
        release,
        host_uid: agent.uid,
        user,
        group,
    })
}

/// The service drop-in's exact text: the service account from the compiled table, the admitted release (64 lowercase
/// hex, the form CP-023 parses) and the host account's uid, nothing from the request.
pub(crate) fn service_dropin(
    release: &ArtifactDigest,
    host_uid: u32,
    user: &str,
    group: &str,
) -> String {
    let hex = release
        .to_string()
        .strip_prefix("sha256:")
        .unwrap_or_default()
        .to_owned();
    format!(
        "[Service]\nUser={user}\nGroup={group}\nEnvironment=NVSTX_PROVIDER_RELEASE_DIGEST={hex}\nEnvironment=NVSTX_PROVIDER_HOST_UID={host_uid}\n"
    )
}

/// The socket drop-in's exact text: fixed constants (§3.9).
pub(crate) fn socket_dropin() -> String {
    format!(
        "[Socket]\nSocketUser={INTERIM_CP023_SOCKET_USER}\nSocketGroup={INTERIM_CP023_SOCKET_GROUP}\n"
    )
}

/// Writes `<unit>.d/50-nv-stx.conf` beside the units: the unit directory and the `.d/` directory must be root-owned
/// and not group- or other-writable; the file is root 0644, written through a temporary name and renamed.
fn write_dropin(h: &Host, unit: &str, text: &str) -> Result<(), Refusal> {
    let trusted = |fd: &OwnedFd, what: &str| -> Result<(), Refusal> {
        let m = fsview::meta(fd).map_err(|e| errno(what, e))?;
        if m.kind != Kind::Directory
            || m.uid != h.root_uid
            || m.group_writable()
            || m.other_writable()
        {
            return Err(Refusal::refused(format!(
                "{what} is not a root-owned, non-writable directory"
            )));
        }
        Ok(())
    };
    let units = fsview::open_dir(&h.root, UNIT_DIR_REL).map_err(|e| errno(UNIT_DIR_REL, e))?;
    trusted(&units, UNIT_DIR_REL)?;
    let d = format!("{unit}.d");
    match rustix::fs::mkdirat(&units, d.as_str(), Mode::from_raw_mode(0o755)) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(e) => return Err(errno(&d, e)),
    }
    let dir = fsview::open_dir(&units, &d).map_err(|e| errno(&d, e))?;
    trusted(&dir, &d)?;
    queue::write_atomic(&dir, DROPIN, text.as_bytes(), 0o644, None)
}

fn ran(s: Result<ChildStatus, Refusal>, call: Call) -> Result<(), Refusal> {
    match s? {
        ChildStatus::Exited(0) => Ok(()),
        other => Err(Refusal::transient(format!(
            "systemctl {:?} ended {other:?}",
            call.argv()
        ))),
    }
}

/// Acts on an authorized plan.
fn execute(h: &Host, plan: &Plan, sys: &mut dyn Systemctl) -> Result<String, Refusal> {
    match plan {
        Plan::Start {
            release,
            host_uid,
            user,
            group,
        } => {
            // SEAM-19 INV-DEP-34: start runs only after both drop-ins are durably in place and systemd reloaded them
            write_dropin(h, INTERIM_UNIT_CONTROL_UNIT, &socket_dropin())?;
            write_dropin(
                h,
                CP023_SERVICE,
                &service_dropin(release, *host_uid, user, group),
            )?;
            ran(sys.run(Call::DaemonReload), Call::DaemonReload)?;
            ran(sys.run(Call::StartSocket), Call::StartSocket)?;
            Ok(format!(
                "{INTERIM_UNIT_CONTROL_UNIT} started for release {release}"
            ))
        }
        Plan::Stop => {
            // the socket first, so it cannot activate the service again, then the service if it runs
            ran(sys.run(Call::StopSocket), Call::StopSocket)?;
            ran(sys.run(Call::StopService), Call::StopService)?;
            Ok(format!(
                "{INTERIM_UNIT_CONTROL_UNIT} and {CP023_SERVICE} stopped"
            ))
        }
    }
}

/// The epoch rule of `InstallRelease` and `ActivateGeneration`: the persisted epoch must equal the request's, else
/// `DEP_MODE_EPOCH_STALE` (SEAM-19 §3.15 "activation re-checks the epoch"). An unreadable epoch is the source's own
/// refusal: production fails closed until the host-journal reader exists (gap 1).
fn epoch_current(req: &HelperRequest, epoch: &mut dyn EpochSource) -> Result<(), Refusal> {
    // SEAM-19 INV-DEP-34 helper: a stale expected_development_epoch is refused before anything is written
    let persisted = epoch.persisted()?;
    if persisted != req.expected_development_epoch {
        return Err(Refusal::coded(
            MODE_EPOCH_STALE,
            format!(
                "expected_development_epoch {} is not the persisted epoch {}",
                req.expected_development_epoch.get(),
                persisted.get()
            ),
        ));
    }
    Ok(())
}

/// What the request does, by its verb.
fn act(
    h: &Host,
    agent: &AgentIds,
    req: &HelperRequest,
    sys: &mut dyn Systemctl,
    epoch: &mut dyn EpochSource,
    ports: &mut dyn InstallPorts,
) -> Result<String, Refusal> {
    let owners = Owners {
        root_uid: h.root_uid,
        root_gid: h.root_gid,
        agent_uid: agent.uid,
    };
    match &req.action {
        HelperAction::UnitControl { .. } => {
            authorize(h, agent, req, epoch).and_then(|plan| execute(h, &plan, sys))
        }
        HelperAction::InstallRelease { artifact } => epoch_current(req, epoch)
            .and_then(|()| install::install_release(&h.root, &owners, artifact, ports)),
        HelperAction::ActivateGeneration {
            target: ActivationTarget::Installation(instance),
            artifact,
            generation,
        } => epoch_current(req, epoch).and_then(|()| {
            install::activate_generation(&h.root, &owners, *instance, artifact, *generation, ports)
        }),
    }
}

/// One run (module doc).
pub(crate) fn drain_queue(
    h: &Host,
    sys: &mut dyn Systemctl,
    epoch: &mut dyn EpochSource,
) -> Result<Done, Refusal> {
    drain_queue_with(h, sys, epoch, &mut NoFailpoints)
}

/// One run, with the writer's ports (tests inject failpoints; production uses [`NoFailpoints`]).
pub(crate) fn drain_queue_with(
    h: &Host,
    sys: &mut dyn Systemctl,
    epoch: &mut dyn EpochSource,
    ports: &mut dyn InstallPorts,
) -> Result<Done, Refusal> {
    let helper = fsview::open_dir(&h.root, HELPER_REL).map_err(|e| errno(HELPER_REL, e))?;
    let Some(Taken { name, bytes }) = queue::take(&helper, h.root_uid, &h.agent)? else {
        return Ok(Done::Idle);
    };
    let agent = h.agent.clone()?;
    let req = HelperRequest::parse(&bytes?).map_err(|e| Refusal::refused(e.to_string()))?;
    if req.file_name() != name {
        return Err(Refusal::refused(
            "the request file is not named <request_id>.json",
        ));
    }
    let id = req.request_id.to_string();
    if let Some((_, recorded)) = queue::read_done(&helper, h.root_uid)?
        .into_iter()
        .find(|(d, _)| *d == id)
    {
        queue::write_result_bytes(&helper, h.root_uid, &agent, &id, &recorded)?;
        return Ok(Done::Duplicate);
    }
    let outcome = act(h, &agent, &req, sys, epoch, ports);
    let result = match &outcome {
        Ok(detail) => HelperResult {
            request_id: req.request_id,
            outcome: Outcome::Executed,
            code: None,
            detail: detail.clone(),
        },
        Err(r) => HelperResult {
            request_id: req.request_id,
            outcome: Outcome::Refused,
            code: Some(r.code.to_owned()),
            detail: r.detail.clone(),
        },
    };
    queue::write_result_bytes(&helper, h.root_uid, &agent, &id, &result.to_json())?;
    queue::record_done(&helper, h.root_uid, &id, &result)?;
    outcome.map(|_| Done::Executed)
}

/// The production run: report and map to the exit status.
pub(crate) fn run_system() -> u8 {
    let result =
        Host::system().and_then(|h| drain_queue(&h, &mut SystemSystemctl, &mut JournalEpoch));
    match result {
        Ok(d) => {
            tracing::info!(svc = "agent", instance = "nv-stx-helper", origin = "core", f.done = ?d,
                "drain-queue: done");
            0
        }
        Err(r) => {
            tracing::error!(svc = "agent", instance = "nv-stx-helper", origin = "core", f.code = r.code,
                f.transient = r.transient, f.detail = %r.detail, "drain-queue: refused");
            r.exit()
        }
    }
}

#[cfg(test)]
#[path = "unit_control_tests.rs"]
mod tests;
