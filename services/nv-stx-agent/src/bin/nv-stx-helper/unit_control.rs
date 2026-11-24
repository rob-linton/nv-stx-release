//! `nv-stx-helper drain-queue --queue /run/nv-stx/helper/queue`: the helper's `UnitControl` verb (SEAM-19 §3.6,
//! S1.18 slice 2a, nv-stx-59's rulings (1)-(3) and R-D; S2.2 task 5d-b-1, the plan "installation-driven provider
//! control" decisions 1-2 and amendments A1-A3 of the SEAM-19 co-owners; WP-D3-07 slice 4c, the compiled provider-unit
//! table; the KMS launch token, slice (a): role units and their per-launch instance token, SEAM-19 §3.6, §3.7,
//! CT-DEP-54).
//!
//! One run:
//! 1. takes one request and consumes the queue first (`queue.rs`);
//! 2. parses it ([`HelperRequest`]): the file must be `<request_id>.json`;
//! 3. a `request_id` in the done ring gets its recorded result written again, and nothing runs;
//! 4. authorizes it ([`authorize`]); anything else is refused with `DEP_HELPER_REFUSED`, the cause named in the
//!    result, and no systemctl call. A **role unit** must be a row of the compiled, closed [`ROLE_UNITS`] set
//!    (`nv-stx-kms.service`, `nv-stx-storage.service`, since S4.22 `nv-stx-lb.service`, and since OQ-D0-17 (B) slice 2
//!    the third-party-runtime `nv-stx-tikv.service` and `nv-stx-pd.service`; [`authorize_role`]):`Start` and `Restart` need an `instance_token` (the §3.7
//!    `InstanceToken`, which the request parser already narrowed to 64 lowercase hex, not all zero), `expected_release`
//!    equal to the role's admitted release (`roles/<role>/active`, §3.9; `release.rs`) and the persisted epoch; `Stop`
//!    needs only the row and refuses a token: it reads no journal and checks neither the epoch nor `expected_release`,
//!    so a role unit can always be stopped (the co-owners' Stop ruling, Q-c, 13 Nov 2026); every other op is refused.
//!    The metadata members are the exception (OQ-D0-17 (B) slice 3, review L3 and L4): their `Stop` needs the epoch
//!    and a `journal_seq` naming the role's current `activating` record, which only the agent's quorum-gated roll
//!    journals ([`gated_meta_stop`]), and their `Start` and `Restart` also need the rendered budget drop-in
//!    ([`preset_rendered`]).
//!    A start or restart's `journal_seq` must also name the role's current `active` `RoleActivation` record (its last
//!    `active` record in the host journal, which the helper reads itself), whose artifact and generation equal both
//!    `roles/<role>/active` and `roles/<role>/generation` (the co-owners' Q-a and ruling 2, C3, slice (b0)); an
//!    `activating` record never authorizes a start. One exception, for a row with [`RoleUnit::adopts_link`] only
//!    (storage and lb): a role's generation-1 `active` record whose artifact is the link stands for that link with no
//!    `generation` file, the state of a card whose role link was written before the role was activated and that the
//!    agent's start adopted ([`current_activation`]). Otherwise the unit must be `nv-stx-provider@<i>.socket` with `<i>` in the closed charset and
//!    the closed hostable list, and the socket of a row of the compiled table
//!    `nv_stx_config::bootstrap::INTERIM_PROVIDER_UNITS` (CP-023; since WP-D3-07 slice 4c, `authn-reference`; and
//!    `cp-020`), Start or Stop, with no instance token. The helper then reads the host journal itself ([`read_host_journal`], never the
//!    agent's word), and which rule binds the request depends on whether the journal holds any `0x8032` installation
//!    record of `<i>` (the merged rule of #1931 and #1808, XO, 11 November 2026):
//!    - **a record of `<i>` exists** (A2): the frame at the request's `journal_seq` must be a `0x8032` installation
//!      record of instance `<i>`, and the record that decides for `<i>` (`nv_stx_config::provider_run::Fold::deciding`:
//!      its current installation's latest record, or with none ever active its latest record, so a replaced
//!      installation's newer record never supersedes it). `Stop` needs that record not to be active and enabled.
//!      `Start` needs the record active and enabled, its artifact equal to `expected_release` and to the admitted
//!      release, the persisted epoch, the instance's service account (ruling (a): in the compiled table, present in
//!      `/etc/passwd` and `/etc/group`, uid and gid not 0), and the release's provider entrypoint (`exec_start.rs`, A3)
//!      equal to the row's compiled entrypoint. node.toml is not read as authority: the journal is the start
//!      authority (step 5 reads it only for a fast-listener address);
//!    - **no record of `<i>` ever** (the interim rule of #1808, nv-stx-59's rulings (a) and (b)): `journal_seq` is the
//!      agent's last committed sequence and binds nothing. `Stop` needs only the unit and a valid request; `Start` also
//!      needs `<i>` in `[providers] hosted` of the root-owned `/etc/nv-stx/node.toml`, its admitted release equal to
//!      `expected_release`, the persisted epoch and its service account;
//!    - when the journal cannot be read whole, `Stop` still passes on the unit rule alone (a provider can always be
//!      stopped; logged at warn), while `Start` fails closed (whether a record exists is unknown);
//!
//!    (S5.8 slice 9) `nv-stx-frontend.service` (HAProxy) has its own rule ([`authorize_frontend`]): `Reload` only, no
//!    instance token, an all-zero `expected_release` and the persisted epoch; `systemctl reload` of it is the whole
//!    action, and start, stop, restart and reload_dropins of it are refused. CP-023's service drop-in also carries
//!    node.toml's `[frontend]` binding (`node_environment`);
//! 5. acts: `Start` writes the socket and service drop-ins, both rendered by the row
//!    (`InterimProviderUnit::socket_dropin`, `InterimProviderUnit::service_dropin`: the one `ExecStart=`, the row's
//!    entrypoint under the admitted release's directory, `User=`, `Group=` and the row's fixed environment; for a row
//!    with a fast listener, cp-020, also `NVSTX_CP020_FAST_ADDR` from node.toml's first `[management] bind` IP and the
//!    listener-registry row's port, or no such line when node.toml gives no usable address ([`fast_addr`])), then
//!    `systemctl daemon-reload` and `systemctl start <socket>`; `Stop` runs `systemctl stop <socket>` then
//!    `systemctl stop <service>`, and writes no drop-in (the existing ones stay; the next `Start` rewrites them). A row
//!    with a management socket (`InterimProviderUnit::mgmt`, today only cp-020: a handler of `nv-stx.mgmt-handler.v1`
//!    whose `nvpv/1` host is nv-stx-lb; the compiled row is the declaration, since the admitted manifest carries no
//!    family list the helper could read) also gets, on `Start`, first its account (`nvstx-cp020`, whose release carries
//!    no fragment so that an older helper installs it: `systemd-sysusers --inline` of the row's compiled line, then
//!    the same usable-account check as any provider's, so `Start` does not require it beforehand), then the unit file
//!    `nv-stx-provider-mgmt@<i>.socket` beside
//!    the drop-ins (rewritten only when its bytes differ; the core `.deb` never ships it, so an older helper accepts
//!    every core `.deb`), `NVSTX_PROVIDER_HOST_UID` = its data host's uid and `NVSTX_PROVIDER_AGENT_UID` = the agent's,
//!    both resolved from the installed accounts ([`host_uid`]), and `systemctl start` of that socket before the
//!    `nvpv/1` socket; on `Stop`, `systemctl stop` of it between the `nvpv/1` socket and the service (skipped when its
//!    unit file was never written). A request naming the management socket itself is refused by the unit rule. A
//!    role unit's `Start` or `Restart` of a row of the compiled `ROLE_TMPFILES` (storage, lb; nv-stx3's SEAM-19 ruling
//!    Q4, EX-D0-08 PR 2) first re-checks the admitted release's installed `share/tmpfiles.d/nv-stx-role.conf` against
//!    the entry of that release's pinned manifest and with the InstallRelease validator and runs
//!    `/usr/bin/systemd-tmpfiles --create <that file>` (a release whose manifest lists none applies nothing); a refused
//!    fragment or a failed run refuses the launch before anything else is written. It then
//!    writes the token to [`LAUNCH_DIR`]`/<unit>.env` (root 0600 in a root 0700
//!    directory, exactly `NVSTX_INSTANCE_TOKEN=<64 hex>`) and the runtime drop-in
//!    `/run/systemd/system/<unit>.d/`[`TOKEN_DROPIN`] holding only `EnvironmentFile=` of that file (never
//!    `Environment=`, which `systemctl show` prints to any local user), each through a temporary name, `fsync` and
//!    rename, then runs `systemctl daemon-reload` and `systemctl start|restart <unit>`; when any of that fails, the
//!    drop-in and the file are removed and systemd reloaded, so a failed launch leaves no token. `Stop` runs
//!    `systemctl stop <unit>`, then removes the drop-in and the file and reloads, whatever the stop did (an absent file
//!    is nothing to remove, so a stop of a unit never started succeeds; a failed stop is reported, never as stopped,
//!    and the files go all the same). The token is
//!    on no argv and in no log field, refusal, result or done-ring line;
//! 6. writes `results/<request_id>.json` and records the request in the done ring (refusals too, so a re-delivered
//!    request returns the same refusal).
//!
//! Steps 4-5 dispatch on the verb: `unit_control` as above; `install_release` and `activate_generation` (S1.7) check
//! the persisted epoch ([`JournalSource`]; `DEP_MODE_EPOCH_STALE` when it differs) and then run the writer in
//! `install.rs`. An installed provider release that carries its `sysusers.d` fragment, which `install.rs` has checked,
//! then gets `/usr/bin/systemd-sysusers <that installed file>` (SEAM-19 §3.4), the way `prepare` applies the core's.
//! A data-service role release's checked fragments get `systemd-sysusers` then `systemd-tmpfiles --create`, each on
//! its installed file (`install.rs` steps 7b and 7c).
//! An `activate_generation` of a role (slice (b0)) also needs, at its `journal_seq`, the role's latest
//! `RoleActivation` record, `activating` with the request's artifact ([`authorize_role_activation`]); its generation is
//! the one written. `install_unit` (S1.4 (a)) checks the epoch the same way and then writes the unit's preset drop-in
//! (`preset_dropin.rs`). Steps 1-3 and 6 are shared.
//!
//! The host journal is read once per run by [`JournalReader`], read-only and as root, through `nv-stx-journal`'s
//! recovery scan; that one read feeds both the epoch gate and the `0x8032` binding, and either fails closed when the
//! journal cannot be read whole (a provider `Stop` excepted, as above; a role unit's `Stop` does not read it).
//!
//! systemctl is `/usr/bin/systemctl` with a fixed argv, a cleared environment, stdin `/dev/null` and no shell, behind
//! the [`Systemctl`] port. Nothing in a drop-in comes from the request; the one request value the helper writes is a
//! role launch's token, to its root-only environment file.

use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::time::Duration;

use nv_stx_config::bootstrap::{
    INTERIM_PROVIDER_UNITS, INTERIM_RELEASES_DIR, InterimMgmtSocket, InterimProviderUnit,
    MAX_BOOTSTRAP_BYTES, MGMT_DATA_HOSTS, NodeBootstrap, frontend_environment,
    interim_provider_service_account, interim_provider_unit,
};
use nv_stx_config::core_layout::{
    AGENT_HOME, RELEASE_ROLE_SYSUSERS, RELEASE_ROLE_TMPFILES, RELEASE_SYSUSERS, SYSTEMD_SYSUSERS,
    SYSTEMD_TMPFILES, role_tmpfiles,
};
use nv_stx_config::devmode::{NEVER_ENTERED, NodeMode};
use nv_stx_config::devmode_record;
use nv_stx_config::helper::{
    ActivationTarget, FRONTEND_UNIT, HelperAction, HelperRequest, HelperResult, LaunchToken,
    Outcome, STORAGE_WORKER_UNITS, UnitOp,
};
use nv_stx_config::installation_record::InstallationState;
use nv_stx_config::instance_token::INSTANCE_TOKEN_ENV;
use nv_stx_config::provider_run::{self, Fold};
use nv_stx_config::role_activation::{self, ActivationState, RoleFold};
use nv_stx_config::upgrade_record::{self, CoreUpgradeRecord};
use nv_stx_journal::frame::{FLAG_SNAPSHOT, FLAG_TOMBSTONE, Frame, JOURNAL_HEADER};
use nv_stx_journal::header::header_payload;
use nv_stx_journal::recover::{self, ReadOnly, State};
use nv_stx_journal::tombstone::RECORD_TYPE as TOMBSTONE;
use nv_stx_package::manifest::{ArtifactKind, ExecutionClass};
use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::topology::ServiceRole;
use rustix::fs::{AtFlags, Dir, Mode, OFlags, unlinkat};
use rustix::io::Errno;
use std::collections::BTreeMap;

use crate::accounts::{self, AgentIds};
use crate::exec_start;
use crate::fsview::{self, Kind};
use crate::install::{self, InstallPorts, NoFailpoints, Owners};
use crate::prepare::{ChildStatus, MAX_ACCOUNT_FILE_BYTES, run_bounded};
use crate::queue::{self, HELPER_REL, Refusal, Taken, errno};
use crate::release::{self, CARD_STATE, ReleaseRoot};

/// systemctl, by absolute path.
pub(crate) const SYSTEMCTL: &str = "/usr/bin/systemctl";

/// CP-023's service unit (its row of the compiled table; kept for the tests).
#[cfg(test)]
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

/// A role unit the helper may start, restart (each with the launch's instance token) or stop (SEAM-19 §3.6, §3.7):
/// a row of the compiled, closed [`ROLE_UNITS`] set, never a name or path taken from the request.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct RoleUnit {
    /// The unit, as the request names it.
    pub(crate) unit: &'static str,
    /// The role: `roles/<role>/active` names its admitted release (§3.9).
    pub(crate) role: &'static str,
    /// The role's entrypoint below the release's `bin/` (the shipped unit's `ExecStart=`).
    pub(crate) entrypoint: &'static str,
    /// The launch environment file's name in [`LAUNCH_DIR`].
    pub(crate) env_file: &'static str,
    /// The role, as `RoleActivation` records and an `ActivateGeneration` role target name it.
    pub(crate) service_role: ServiceRole,
    /// The artifact kind of the role's releases (`install::activate_role` refuses any other).
    pub(crate) kind: ArtifactKind,
    /// The execution class of the role's releases (likewise).
    pub(crate) class: ExecutionClass,
    /// The account the shipped unit runs as (its `User=`, SEAM-19 §3.4): `install::activate_role` activates the role
    /// only on a node whose `/etc/passwd` holds it (the interim role-eligibility signal, see `install::role_eligible`).
    pub(crate) account: &'static str,
    /// Whether a start or restart is bound to the role's journalled activation ([`Activation`]); compiled here only.
    pub(crate) activation: Activation,
    /// Whether the role's generation-1 `active` `RoleActivation` record may stand for a `roles/<role>/active` link that
    /// has no `generation` file ([`current_activation`]): storage and lb (S4.22), never kms. A storage card's link was written before
    /// storage was an activated role (by hand, `tools/bench/s118-b2/b2-root.sh`), and the agent's first start after the
    /// upgrade journals that link's `active` record instead of asking an operator to admit it again (the XO's q134,
    /// change 1); the agent cannot write the `generation` file, and the hand-laid release has no staged manifest for
    /// `ActivateGeneration` to verify. kms never: only `ActivateGeneration` ever writes its link, with its generation.
    pub(crate) adopts_link: bool,
}

/// How a role unit's start or restart is bound to the host journal (nv-stx3's option (B), 14 November 2026). The
/// interim `NotYet` binding (storage before it was an activated role) is gone: every role row is [`Activation::Required`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Activation {
    /// The role's releases are activated through `ActivateGeneration`, and a start or restart's `journal_seq` must name
    /// its current `active` `RoleActivation` record ([`current_activation`]).
    Required,
}

/// The role units a `UnitControl` may name (KMS launch token, slice (a); the storage launch token). Adding a role is a
/// later, reviewed row.
pub(crate) const ROLE_UNITS: &[RoleUnit] = &[
    RoleUnit {
        unit: "nv-stx-kms.service",
        role: "kms",
        entrypoint: "nv-stx-kms",
        env_file: "nv-stx-kms.service.env",
        service_role: ServiceRole::Kms,
        kind: ArtifactKind::KmsService,
        class: ExecutionClass::KmsService,
        account: "nvstx-kms",
        activation: Activation::Required,
        adopts_link: false,
    },
    // The storage role (packaging/storage/systemd/nv-stx-storage.service: `User=nvstx-storage`, `ExecStart=` below
    // `roles/storage/active/bin/nv-stx-storage`; the account from packaging/storage/sysusers.d/nv-stx-storage.conf).
    // `Required` since storage joined `nv_stx_config::role_activation::ACTIVATED_ROLES` (the XO's q134, PR1).
    RoleUnit {
        unit: "nv-stx-storage.service",
        role: "storage",
        entrypoint: "nv-stx-storage",
        env_file: "nv-stx-storage.service.env",
        service_role: ServiceRole::Storage,
        kind: ArtifactKind::DataService,
        class: ExecutionClass::DataService,
        account: "nvstx-storage",
        activation: Activation::Required,
        adopts_link: true,
    },
    // The lb role (packaging/lb/systemd/nv-stx-lb.service: `User=nvstx-lb`, `ExecStart=` below
    // `roles/lb/active/bin/nv-stx-lb`; a data-service release, SEAM-19 §3.2 "Ingress" row). `Required` since lb joined
    // `nv_stx_config::role_activation::ACTIVATED_ROLES` (S4.22, the XO's option (b)); it adopts a link written before
    // it was activated, as storage does (the agent's adopt-on-start, `mgmt::lb_launch`).
    RoleUnit {
        unit: "nv-stx-lb.service",
        role: "lb",
        entrypoint: "nv-stx-lb",
        env_file: "nv-stx-lb.service.env",
        service_role: ServiceRole::Lb,
        kind: ArtifactKind::DataService,
        class: ExecutionClass::DataService,
        account: "nvstx-lb",
        activation: Activation::Required,
        adopts_link: true,
    },
    // The TiKV store and the PD member (OQ-D0-17 (B) slice 2): third-party-runtime releases of the pinned v8.5.8
    // binaries (`cargo xtask package-runtime`), one unit each (packaging/meta/systemd/nv-stx-{tikv,pd}.service:
    // `User=nvstx-tikv`, shared, SEAM-19 §3.4; `ExecStart=` below `roles/<role>/active/bin/<entrypoint>`). The role is
    // the SEAM-18 `svc` spelling, as every row's. `Required`: activated one member at a time through
    // `ActivateGeneration` (slice 3 drives the roll); never an adopted link, since no card has a hand-laid one.
    RoleUnit {
        unit: "nv-stx-tikv.service",
        role: "metadata-tikv",
        entrypoint: "tikv-server",
        env_file: "nv-stx-tikv.service.env",
        service_role: ServiceRole::MetadataTikv,
        kind: ArtifactKind::ThirdPartyRuntime,
        class: ExecutionClass::ThirdPartyRuntime,
        account: "nvstx-tikv",
        activation: Activation::Required,
        adopts_link: false,
    },
    RoleUnit {
        unit: "nv-stx-pd.service",
        role: "metadata-pd",
        entrypoint: "pd-server",
        env_file: "nv-stx-pd.service.env",
        service_role: ServiceRole::MetadataPd,
        kind: ArtifactKind::ThirdPartyRuntime,
        class: ExecutionClass::ThirdPartyRuntime,
        account: "nvstx-tikv",
        activation: Activation::Required,
        adopts_link: false,
    },
];

/// The row of `unit`, if it is a role unit of [`ROLE_UNITS`].
pub(crate) fn role_unit(unit: &str) -> Option<&'static RoleUnit> {
    ROLE_UNITS.iter().find(|r| r.unit == unit)
}

/// The row of `role`, if it has one in [`ROLE_UNITS`].
pub(crate) fn role_row(role: ServiceRole) -> Option<&'static RoleUnit> {
    ROLE_UNITS.iter().find(|r| r.service_role == role)
}

/// The root-only (root 0700) directory of the role units' launch environment files, below `/run/nv-stx/helper`; on
/// tmpfs, so a token never outlives the boot.
pub(crate) const LAUNCH_DIR: &str = "/run/nv-stx/helper/launch";

/// systemd's runtime unit directory, relative to `/` (tmpfs; only root can write it).
pub(crate) const RUNTIME_UNIT_DIR_REL: &str = "run/systemd/system";

/// The role unit's runtime drop-in naming its launch environment file.
pub(crate) const TOKEN_DROPIN: &str = "60-nv-stx-instance-token.conf";

/// The fixed calls: systemctl, each on a unit of a compiled row, and systemd-sysusers and systemd-tmpfiles on an
/// installed release's own fragment; nothing else is ever run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Call {
    DaemonReload,
    StartSocket(&'static InterimProviderUnit),
    StopSocket(&'static InterimProviderUnit),
    /// Starts a compiled row's management socket ([`InterimProviderUnit::mgmt`]), before its `nvpv/1` socket.
    StartMgmtSocket(&'static InterimMgmtSocket),
    /// Stops a compiled row's management socket, after its `nvpv/1` socket and before its service.
    StopMgmtSocket(&'static InterimMgmtSocket),
    StopService(&'static InterimProviderUnit),
    /// Restarts the service only if it runs (systemd's `try-restart`): a Start whose service drop-in changed.
    TryRestartService(&'static InterimProviderUnit),
    StartRole(&'static RoleUnit),
    RestartRole(&'static RoleUnit),
    StopRole(&'static RoleUnit),
    /// (TPR first install) `systemctl enable` of a TiKV or PD member unit (its `[Install]` `WantedBy=
    /// multi-user.target`), only after an `ActivateGeneration` of its role succeeded, so the member returns after a
    /// reboot; never at InstallRelease, so no member starts on boot before its generation is activated.
    EnableRole(&'static RoleUnit),
    /// (CP-001 / S4.23 T2 (b) P2) `systemctl start` of one of [`STORAGE_WORKER_UNITS`], a compiled name.
    StartWorkerUnit(&'static str),
    /// (S5.8 slice 9) `systemctl reload nv-stx-frontend.service`: HAProxy re-reads its configuration.
    ReloadFrontend,
    /// `systemd-sysusers` on the installed `releases/<digest>/`[`RELEASE_SYSUSERS`], after `install.rs` checked it.
    Sysusers(ArtifactDigest),
    /// `systemd-sysusers` on the installed `releases/<digest>/`[`RELEASE_ROLE_SYSUSERS`] of a data-service release,
    /// after `install.rs` checked it (step 7b).
    RoleSysusers(ArtifactDigest),
    /// `systemd-tmpfiles --create` on the installed `releases/<digest>/`[`RELEASE_ROLE_TMPFILES`] of a data-service
    /// release, after `install.rs` checked it: at InstallRelease (step 7c) and before each start of its role unit.
    /// Never `--remove`, `--clean` or `--boot`, never a directory or a glob.
    RoleTmpfiles(ArtifactDigest),
    /// `systemd-sysusers --inline <line>`: a compiled row's own account line
    /// ([`InterimProviderUnit::helper_account`]), never request text.
    SysusersInline(&'static str),
}

impl Call {
    /// The argv, program first: compiled unit names and, for `Sysusers`, the installed release's fixed path built from
    /// its digest; never a request value (so never an instance token).
    pub(crate) fn argv(self) -> Vec<String> {
        let v = |a: &[&str]| a.iter().map(|s| (*s).to_owned()).collect();
        match self {
            Self::DaemonReload => v(&[SYSTEMCTL, "daemon-reload"]),
            Self::StartSocket(u) => v(&[SYSTEMCTL, "start", u.socket]),
            Self::StopSocket(u) => v(&[SYSTEMCTL, "stop", u.socket]),
            Self::StartMgmtSocket(m) => v(&[SYSTEMCTL, "start", m.socket]),
            Self::StopMgmtSocket(m) => v(&[SYSTEMCTL, "stop", m.socket]),
            Self::StopService(u) => v(&[SYSTEMCTL, "stop", u.service]),
            Self::TryRestartService(u) => v(&[SYSTEMCTL, "try-restart", u.service]),
            Self::StartRole(u) => v(&[SYSTEMCTL, "start", u.unit]),
            Self::RestartRole(u) => v(&[SYSTEMCTL, "restart", u.unit]),
            Self::StopRole(u) => v(&[SYSTEMCTL, "stop", u.unit]),
            Self::EnableRole(u) => v(&[SYSTEMCTL, "enable", u.unit]),
            Self::StartWorkerUnit(u) => v(&[SYSTEMCTL, "start", u]),
            Self::ReloadFrontend => v(&[SYSTEMCTL, "reload", FRONTEND_UNIT]),
            Self::Sysusers(d) => vec![
                SYSTEMD_SYSUSERS.to_owned(),
                format!(
                    "{INTERIM_RELEASES_DIR}/{}/{RELEASE_SYSUSERS}",
                    nv_stx_package::digest::hex(&d.0)
                ),
            ],
            Self::RoleSysusers(d) => vec![
                SYSTEMD_SYSUSERS.to_owned(),
                format!(
                    "{INTERIM_RELEASES_DIR}/{}/{RELEASE_ROLE_SYSUSERS}",
                    nv_stx_package::digest::hex(&d.0)
                ),
            ],
            Self::RoleTmpfiles(d) => vec![
                SYSTEMD_TMPFILES.to_owned(),
                "--create".to_owned(),
                format!(
                    "{INTERIM_RELEASES_DIR}/{}/{RELEASE_ROLE_TMPFILES}",
                    nv_stx_package::digest::hex(&d.0)
                ),
            ],
            Self::SysusersInline(line) => v(&[SYSTEMD_SYSUSERS, "--inline", line]),
        }
    }
}

/// Runs the fixed calls. Production runs the fixed argv; tests record the calls.
pub(crate) trait Systemctl {
    fn run(&mut self, call: Call) -> Result<ChildStatus, Refusal>;
}

/// The host journal's facts a request is checked against: the persisted development epoch (every verb) and the
/// `0x8032` installation records (`UnitControl`). Production reads both from one read of the journal
/// ([`JournalReader`]).
pub(crate) trait JournalSource {
    /// The persisted development epoch.
    fn persisted(&mut self) -> Result<DevelopmentEpoch, Refusal>;
    /// The `0x8032` records, decoded.
    fn installations(&mut self) -> Result<Fold, Refusal>;
    /// The `RoleActivation` records, folded per role and keyed by the role's code; a record that does not decode or a
    /// generation that goes back refuses them all (fail closed).
    fn role_activations(&mut self) -> Result<BTreeMap<u16, RoleFold>, Refusal>;
    /// The persisted development mode and epoch (`dev_dump`, S2.11 slice 2). A source that cannot say refuses: the
    /// default fails closed, so no source reads as `Development` by omission.
    fn mode(&mut self) -> Result<(NodeMode, DevelopmentEpoch), Refusal> {
        Err(Refusal::refused(
            "this journal source does not read the development mode",
        ))
    }
    /// The host-journal type `0x0045` record at `seq` (`install_webhook_file`, CP-001 / S4.23 T2 (b) P1), `None` when
    /// the frame there is another type or absent. The default fails closed: no source binds a delivery by omission.
    fn webhook_delivery_at(
        &mut self,
        _seq: u64,
    ) -> Result<Option<nv_stx_config::webhook_file::WebhookFileDelivery>, Refusal> {
        Err(Refusal::refused(
            "this journal source does not read webhook file deliveries",
        ))
    }
}

/// The real systemctl.
pub(crate) struct SystemSystemctl;

impl Systemctl for SystemSystemctl {
    fn run(&mut self, call: Call) -> Result<ChildStatus, Refusal> {
        // INV-DEP-34 helper: a fixed argv by absolute path, env_clear, stdin /dev/null, no shell
        let argv = call.argv();
        let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
        run_bounded(&argv, SYSTEMCTL_TIMEOUT)
            .map(|o| o.status)
            .map_err(|e| Refusal::transient(format!("{argv:?}: {e:?}")))
    }
}

/// The production journal source: the host journal beneath the host's root, read once by [`read_host_journal`] on
/// first use and kept for the run, so the epoch gate and the `0x8032` binding see the same frames. A refusal is logged
/// here, with the path and what failed, before `drain_queue` reports it.
pub(crate) struct JournalReader<'a> {
    host: &'a Host,
    read: Option<Result<HostJournal, Refusal>>,
}

impl<'a> JournalReader<'a> {
    pub(crate) fn new(host: &'a Host) -> Self {
        Self { host, read: None }
    }

    fn journal(&mut self) -> Result<&HostJournal, Refusal> {
        let host = self.host;
        self.read
            .get_or_insert_with(|| {
                read_host_journal(host).inspect_err(|r| {
                    tracing::warn!(svc = "agent", instance = "nv-stx-helper", origin = "core", f.transient = r.transient,
                        f.detail = %r.detail, "drain-queue: the host journal cannot be read");
                })
            })
            .as_ref()
            .map_err(Clone::clone)
    }
}

impl JournalSource for JournalReader<'_> {
    fn persisted(&mut self) -> Result<DevelopmentEpoch, Refusal> {
        self.journal()?.epoch()
    }

    fn installations(&mut self) -> Result<Fold, Refusal> {
        self.journal()?.installations()
    }

    fn role_activations(&mut self) -> Result<BTreeMap<u16, RoleFold>, Refusal> {
        self.journal()?.role_activations()
    }

    fn mode(&mut self) -> Result<(NodeMode, DevelopmentEpoch), Refusal> {
        self.journal()?.mode()
    }

    fn webhook_delivery_at(
        &mut self,
        seq: u64,
    ) -> Result<Option<nv_stx_config::webhook_file::WebhookFileDelivery>, Refusal> {
        self.journal()?.webhook_delivery_at(seq)
    }
}

/// The agent's host-journal directory below its state root: `Store::open_agent`'s `<state_root>/journal`, where the
/// agent's state root is [`AGENT_HOME`] (its `mgmt::identity::PRODUCTION_STATE_ROOT`).
const JOURNAL_SUBDIR: &str = "journal";

/// The most bytes read from the `log-` segments together: the 16 MiB host state budget (SEAM-19 §3.20; the agent's
/// journal, audit and reserve shares total 11 MiB).
pub(crate) const MAX_JOURNAL_BYTES: u64 = 16 << 20;

/// The most entries read from the journal directory.
const MAX_JOURNAL_ENTRIES: usize = 4096;

/// The `JournalHeader` payload version, and the only header format, this reader knows (the agent writes 1).
const HEADER_PAYLOAD_VERSION: u16 = 1;

/// The seq of `log-<16 lowercase hex>.nvj` (the agent's `journal::layout::seq_of` naming).
fn log_seq(name: &[u8]) -> Option<u64> {
    let hex = name.strip_prefix(b"log-")?.strip_suffix(b".nvj")?;
    if hex.len() != 16
        || !hex
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        return None;
    }
    u64::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()
}

/// One whole read of the agent's host journal: its committed frames, in seq order, with the directory for messages.
pub(crate) struct HostJournal {
    dir_shown: String,
    frames: Vec<Frame>,
}

impl HostJournal {
    /// The persisted development epoch: per SEAM-19 §3.21, the floor reading of `0x8050` (no record is
    /// [`NEVER_ENTERED`], else the last one); an unreadable record is never read as Production or epoch 1.
    pub(crate) fn epoch(&self) -> Result<DevelopmentEpoch, Refusal> {
        self.mode().map(|(_, epoch)| epoch)
    }

    /// The persisted development mode and epoch: the floor reading of `0x8050` as [`Self::epoch`] reads it (no record
    /// is [`NEVER_ENTERED`], `Production`; else the last one); an unreadable record is refused, never `Development`.
    pub(crate) fn mode(&self) -> Result<(NodeMode, DevelopmentEpoch), Refusal> {
        let (mut mode, mut epoch) = NEVER_ENTERED;
        for f in self
            .frames
            .iter()
            .filter(|f| f.record_type == devmode_record::RECORD_TYPE)
        {
            let r = devmode_record::decode(&f.payload, f.payload_version).map_err(|e| {
                Refusal::refused(format!(
                    "{}: the 0x8050 record at seq {}: {e} (newer than this reader supports, or damage)",
                    self.dir_shown, f.seq
                ))
            })?;
            mode = r.mode;
            epoch = r.development_epoch;
        }
        Ok((mode, epoch))
    }

    /// The `0x8041 CoreUpgrade` record committed at `seq`, if that frame is one: the record a core-update request's
    /// `journal_seq` names (SEAM-19 §3.18 "U re-verifies digest + epoch"). A frame at `seq` of another type is `None`;
    /// a `0x8041` frame that does not decode is refused, never skipped.
    pub(crate) fn core_upgrade_at(&self, seq: u64) -> Result<Option<CoreUpgradeRecord>, Refusal> {
        let Some(f) = self.frames.iter().find(|f| f.seq == seq) else {
            return Ok(None);
        };
        if f.record_type != upgrade_record::RECORD_TYPE {
            return Ok(None);
        }
        upgrade_record::decode(&f.payload, f.payload_version)
            .map(Some)
            .map_err(|e| {
                Refusal::refused(format!(
                    "{}: the 0x8041 record at seq {seq}: {e} (newer than this reader supports, or damage)",
                    self.dir_shown
                ))
            })
    }

    /// The host-journal type `0x0045` `WebhookFileDelivery` record committed at `seq` (CP-001 / S4.23 T2 (b) P1; not
    /// SEAM-02 ID kind `0x0045`), if that frame is one: the record an `install_webhook_file` request's `journal_seq`
    /// names. A frame at `seq` of another type is `None`; a `0x0045` frame that does not decode is refused, never
    /// skipped.
    pub(crate) fn webhook_delivery_at(
        &self,
        seq: u64,
    ) -> Result<Option<nv_stx_config::webhook_file::WebhookFileDelivery>, Refusal> {
        use nv_stx_config::webhook_file as wf;
        let Some(f) = self.frames.iter().find(|f| f.seq == seq) else {
            return Ok(None);
        };
        if f.record_type != wf::RECORD_TYPE {
            return Ok(None);
        }
        wf::decode(&f.payload, f.payload_version)
            .map(Some)
            .map_err(|e| {
                Refusal::refused(format!(
                    "{}: the 0x0045 record at seq {seq}: {e} (newer than this reader supports, or damage)",
                    self.dir_shown
                ))
            })
    }

    /// The `0x8032` installation records; the first one that does not decode refuses them all (A1).
    pub(crate) fn installations(&self) -> Result<Fold, Refusal> {
        provider_run::fold(self.frames.iter().map(|f| {
            (
                f.seq,
                f.record_type,
                f.payload_version,
                f.payload.as_slice(),
            )
        }))
        .map_err(|e| {
            Refusal::refused(format!(
                "{}: {e} (newer than this reader supports, or damage)",
                self.dir_shown
            ))
        })
    }

    /// The `RoleActivation` records, folded per role (`nv_stx_config::role_activation::fold`); a frame that does not
    /// decode, or a generation that goes back, refuses them all.
    pub(crate) fn role_activations(&self) -> Result<BTreeMap<u16, RoleFold>, Refusal> {
        role_activation::fold(self.frames.iter().map(|f| role_activation::Frame {
            seq: f.seq,
            record_type: f.record_type,
            payload_version: f.payload_version,
            payload: f.payload.as_slice(),
        }))
        .map_err(|e| {
            Refusal::refused(format!(
                "{}: {e} (newer than this reader supports, or damage)",
                self.dir_shown
            ))
        })
    }
}

/// The persisted development epoch, read from the agent's host journal ([`read_host_journal`], then
/// [`HostJournal::epoch`]).
#[cfg(test)]
pub(crate) fn read_journal_epoch(h: &Host) -> Result<DevelopmentEpoch, Refusal> {
    read_host_journal(h)?.epoch()
}

/// The agent's host journal, read whole and read-only.
///
/// The journal is `<root>/var/lib/nv-stx/agent/journal/log-*.nvj`. It is opened beneath the root descriptor with no
/// symlink, never written, created, truncated or repaired, and no lock is taken: the agent's `journal.lock` is its
/// writer's exclusive `flock`, which a reader holding it would block, and the agent reads the segments before it opens
/// the journal without the lock (`journal::recorded_node`). The frames come from `nv-stx-journal`'s recovery scan, the
/// one NVJ1 codec; their payloads are decoded by their owners' codecs ([`HostJournal::epoch`]: `0x8050` through
/// `nv_stx_config::devmode_record`; [`HostJournal::installations`]: `0x8032` through
/// `nv_stx_config::installation_record`).
///
/// Fail closed, never `Production`, epoch 1 or "no installation" on doubt:
/// - a missing journal directory, or one with no `log-` segment, is refused: the journal is unknown;
/// - a frame that does not decode whole or fails its CRC (a torn tail, an unfinished batch, damage) is transient, so
///   a later request can read it after the writer finishes; an earlier frame is never used instead;
/// - an unknown critical record type or a `JournalHeader` that is not format 1 is refused (newer than this reader
///   supports, or damage);
/// - a compacted journal (a `snapshot-` file, a `0x8002` marker, or a chain not starting at seq 1; SEAM-19 0.44) is
///   refused: this reader handles only the uncompacted layout (the agent's open rule 0), the only one a card has until
///   compaction has a product caller;
/// - more than [`MAX_JOURNAL_BYTES`] of segments or [`MAX_JOURNAL_ENTRIES`] directory entries is refused.
pub(crate) fn read_host_journal(h: &Host) -> Result<HostJournal, Refusal> {
    read_host_journal_beneath(&h.root, &h.root_path)
}

/// [`read_host_journal`] beneath `root` (shown as `root_path`), for a caller with no [`Host`] (the core updater).
pub(crate) fn read_host_journal_beneath(
    root: &OwnedFd,
    root_path: &std::path::Path,
) -> Result<HostJournal, Refusal> {
    let rel = format!("{}/{JOURNAL_SUBDIR}", AGENT_HOME.trim_start_matches('/'));
    let dir_shown = root_path.join(&rel).display().to_string();
    let shown = |name: &str| format!("{dir_shown}/{name}");
    let dir = match fsview::open_dir(root, &rel) {
        Ok(d) => d,
        Err(Errno::NOENT) => {
            return Err(Refusal::refused(format!(
                "{dir_shown}: the host journal is missing, so the persisted development epoch is unknown, and so are the installations"
            )));
        }
        Err(e) => return Err(errno(&dir_shown, e)),
    };
    let mut seqs = Vec::new();
    let mut entries = 0usize;
    for entry in Dir::read_from(&dir).map_err(|e| errno(&dir_shown, e))? {
        let entry = entry.map_err(|e| errno(&dir_shown, e))?;
        entries = entries.saturating_add(1);
        if entries > MAX_JOURNAL_ENTRIES {
            return Err(Refusal::refused(format!(
                "{dir_shown}: more than {MAX_JOURNAL_ENTRIES} directory entries"
            )));
        }
        let n = entry.file_name().to_bytes();
        // the writer's temporary files (a segment roll, a compaction marker) are not part of the journal yet
        if n.ends_with(b".nvj.tmp") || n.starts_with(b".tmp-marker-") {
            continue;
        }
        if n.starts_with(b"snapshot-") {
            return Err(Refusal::refused(format!(
                "{dir_shown}: a snapshot exists; the helper reads only an uncompacted host journal"
            )));
        }
        if n.starts_with(b"log-") {
            let Some(s) = log_seq(n) else {
                return Err(Refusal::refused(format!(
                    "{dir_shown}: {} is not a log-<16 lowercase hex>.nvj name",
                    String::from_utf8_lossy(n)
                )));
            };
            seqs.push(s);
        }
    }
    if seqs.is_empty() {
        return Err(Refusal::refused(format!(
            "{dir_shown}: the host journal holds no log- segment, so the persisted development epoch is unknown, and so are the installations"
        )));
    }
    seqs.sort_unstable();
    let mut segments: Vec<(String, Vec<u8>)> = Vec::with_capacity(seqs.len());
    let mut budget = MAX_JOURNAL_BYTES;
    let too_big = || {
        Refusal::refused(format!(
            "{dir_shown}: the log- segments exceed {MAX_JOURNAL_BYTES} bytes"
        ))
    };
    for s in seqs {
        let name = format!("log-{s:016x}.nvj");
        let fd = fsview::open_file(&dir, &name).map_err(|e| errno(&shown(&name), e))?;
        let m = fsview::meta(&fd).map_err(|e| errno(&shown(&name), e))?;
        if m.kind != Kind::Regular {
            return Err(Refusal::refused(format!(
                "{}: not a regular file",
                shown(&name)
            )));
        }
        if m.size > budget {
            return Err(too_big());
        }
        let b = fsview::read_bounded(fd, budget).map_err(|e| errno(&shown(&name), e))?;
        let len = u64::try_from(b.len()).unwrap_or(u64::MAX);
        if len > budget {
            return Err(too_big());
        }
        budget = budget.saturating_sub(len);
        segments.push((name, b));
    }
    let refs: Vec<&[u8]> = segments.iter().map(|(_, b)| b.as_slice()).collect();
    let rec = recover::scan(&refs);
    let seg = |i: usize| shown(segments.get(i).map_or("?", |(n, _)| n.as_str()));
    match &rec.state {
        State::Writable => {}
        State::ReadOnly(ReadOnly::UnknownCritical { record_type }) => {
            return Err(Refusal::refused(format!(
                "{dir_shown}: critical record type {record_type:#06x} is newer than this reader supports"
            )));
        }
        State::ReadOnly(ReadOnly::Corruption { segment, offset }) => {
            return Err(Refusal::transient(format!(
                "{}: the frame at offset {offset} does not decode whole or fails its CRC; no earlier frame is used",
                seg(*segment)
            )));
        }
        State::ReadOnly(other) => {
            return Err(Refusal::refused(format!(
                "{dir_shown}: the host journal is damaged ({other:?})"
            )));
        }
    }
    if let Some((i, at)) = rec.truncate {
        return Err(Refusal::transient(format!(
            "{}: torn tail at offset {at} (a frame or batch the writer has not finished); no earlier frame is used",
            seg(i)
        )));
    }
    // every segment's JournalHeader re-encodes byte for byte through the one header codec, for one node
    let mut node: Option<[u8; 16]> = None;
    for f in rec
        .frames
        .iter()
        .filter(|f| f.record_type == JOURNAL_HEADER)
    {
        // map(3) {1: format, 2: bytes(16) node, 3: seq}: the node starts after `a3 01 <fmt> 02 50`
        let n = f
            .payload
            .get(5..21)
            .and_then(|b| <[u8; 16]>::try_from(b).ok());
        let known = f.payload_version == HEADER_PAYLOAD_VERSION
            && n.is_some_and(|n| {
                header_payload(&n, f.seq) == f.payload && node.is_none_or(|p| p == n)
            });
        if !known {
            return Err(Refusal::refused(format!(
                "{dir_shown}: the JournalHeader at seq {} is not format {HEADER_PAYLOAD_VERSION} of this node (a newer journal format than this reader supports, or damage)",
                f.seq
            )));
        }
        node = n;
    }
    // a journal the agent wrote always opens with its JournalHeader (written through tmp, sync and rename): no frame,
    // or another first frame, is damage, never the floor reading (the agent's own reader refuses it the same way)
    if rec
        .frames
        .first()
        .is_none_or(|f| f.record_type != JOURNAL_HEADER)
    {
        return Err(Refusal::refused(format!(
            "{dir_shown}: the host journal holds no JournalHeader first frame (empty or damaged)"
        )));
    }
    if rec.frames.first().is_some_and(|f| f.seq != 1)
        || rec
            .frames
            .iter()
            .any(|f| f.record_type == TOMBSTONE || f.flags & (FLAG_SNAPSHOT | FLAG_TOMBSTONE) != 0)
    {
        return Err(Refusal::refused(format!(
            "{dir_shown}: the host journal is compacted; the helper reads only an uncompacted host journal"
        )));
    }
    Ok(HostJournal {
        dir_shown,
        frames: rec.frames,
    })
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

/// One account file `rel` beneath `root` (root-owned, not group- or other-writable, bounded, UTF-8).
fn account_file(root: &OwnedFd, root_uid: u32, rel: &str) -> Result<String, Refusal> {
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
}

/// `/etc/passwd` beneath `root`, parsed (root-owned, not group- or other-writable).
pub(crate) fn passwd_entries(
    root: &OwnedFd,
    root_uid: u32,
) -> Result<Vec<accounts::PasswdEntry>, Refusal> {
    accounts::parse_passwd(&account_file(root, root_uid, "etc/passwd")?)
        .map_err(|e| Refusal::refused(e.rule))
}

/// `/etc/passwd` and `/etc/group`, parsed (root-owned, not group- or other-writable).
pub(crate) fn account_files(
    root: &OwnedFd,
    root_uid: u32,
) -> Result<(Vec<accounts::PasswdEntry>, Vec<accounts::GroupEntry>), Refusal> {
    let passwd = passwd_entries(root, root_uid)?;
    let group = accounts::parse_group(&account_file(root, root_uid, "etc/group")?)
        .map_err(|e| Refusal::refused(e.rule))?;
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

/// The service account a provider Start authorizes with: [`service_account`] (present and usable now), except for a
/// row whose account the helper creates itself ([`InterimProviderUnit::helper_account`], cp-020), which may still be
/// absent: its names come from the same compiled table, and [`execute`] applies the row's line and then requires the
/// account usable by [`service_account`] before it writes or starts anything else.
fn start_account(
    h: &Host,
    row: &InterimProviderUnit,
) -> Result<(&'static str, &'static str), Refusal> {
    if row.helper_account.is_none() {
        return service_account(&h.root, h.root_uid, row.instance);
    }
    // SEAM-19 INV-DEP-34: the account comes from a compiled table, never from %i or the request
    interim_provider_service_account(row.instance).ok_or_else(|| {
        Refusal::refused(format!(
            "provider instance {} has no service account in the compiled table",
            row.instance
        ))
    })
}

/// The uid a provider's service drop-in names as `NVSTX_PROVIDER_HOST_UID`, resolved from the installed accounts when
/// the helper renders, never compiled: the agent's for a row without a management socket; for a row with one
/// ([`InterimProviderUnit::mgmt`], a handler of `nv-stx.mgmt-handler.v1` hosted by a data service) its data host's,
/// which must be one of [`MGMT_DATA_HOSTS`], be in `/etc/passwd` and `/etc/group` with a uid and gid other than 0, and
/// differ from the agent's (the provider refuses equal uids with exit 78).
pub(crate) fn host_uid(
    h: &Host,
    agent: &AgentIds,
    row: &InterimProviderUnit,
) -> Result<u32, Refusal> {
    let Some(m) = &row.mgmt else {
        return Ok(agent.uid);
    };
    // SEAM-19 INV-DEP-34: a management socket only for a provider a data service hosts, from the compiled row
    if !MGMT_DATA_HOSTS.contains(&m.data_host) {
        return Err(Refusal::refused(format!(
            "{} names data host {}, which is not nv-stx-lb or nv-stx-storage",
            row.instance, m.data_host
        )));
    }
    let (passwd, groups) = account_files(&h.root, h.root_uid)?;
    let (uid, _) =
        accounts::service_account(&passwd, &groups, m.data_host, m.data_host).map_err(|e| {
            Refusal::refused(format!(
                "{}'s data host account {} is not usable: {}",
                row.instance, m.data_host, e.rule
            ))
        })?;
    if uid == agent.uid {
        return Err(Refusal::refused(format!(
            "{}'s data host account {} has the agent's uid {uid}",
            row.instance, m.data_host
        )));
    }
    Ok(uid)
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
        /// The compiled row of the requested socket.
        unit: &'static InterimProviderUnit,
        release: ArtifactDigest,
        /// `NVSTX_PROVIDER_HOST_UID`: the agent's uid, or for a row with a management socket its data host's
        /// ([`host_uid`]).
        host_uid: u32,
        /// `NVSTX_PROVIDER_AGENT_UID`, written only for a row with a management socket.
        agent_uid: u32,
        /// The service drop-in's `User=`, from the compiled table.
        user: &'static str,
        /// The service drop-in's `Group=`, from the compiled table.
        group: &'static str,
        /// The service drop-in's `Environment=` lines of the row's node.toml settings, checked (S4.28 R2b;
        /// [`node_environment`]); empty for a row with none.
        node_env: String,
    },
    Stop(&'static InterimProviderUnit),
    /// Start or restart a role unit with the launch's instance token in its environment.
    RoleLaunch {
        unit: &'static RoleUnit,
        restart: bool,
        /// The role's admitted release, equal to `expected_release`.
        release: ArtifactDigest,
        token: LaunchToken,
    },
    /// Stop a role unit and remove its instance token.
    RoleStop(&'static RoleUnit),
    /// (S5.8 slice 9) `systemctl reload` of [`FRONTEND_UNIT`].
    FrontendReload,
    /// (CP-001 / S4.23 T2 (b) P2) `systemctl start` of one of [`STORAGE_WORKER_UNITS`] (already active is a no-op).
    WorkerStart(&'static str),
}

/// Whether `[providers] hosted` in the root-owned `/etc/nv-stx/node.toml` names `instance` (the rule for an instance
/// with no `0x8032` record ever).
fn hosted(h: &Host, instance: &str) -> Result<bool, Refusal> {
    Ok(read_node(h)?.providers.hosts(instance))
}

/// The service drop-in lines of `row`'s node.toml settings (S4.28 R2b; `InterimProviderUnit::node_environment`):
/// empty, and node.toml not read, for a row with none; otherwise read from the root-owned `/etc/nv-stx/node.toml` and
/// checked again by the writer. A missing or refused value refuses the Start before anything is written.
///
/// (S5.8 slice 9) CP-023's row also carries this node's `[frontend]` binding
/// (`nv_stx_config::bootstrap::frontend_environment`), the only scope its closed internal frontend-config op renders
/// (SEAM-14 owner ruling, nv-stx7, 20 Nov 2026 (S5.8 slice 9, option b); interim (D3), replaced by the assignment
/// record (SEAM-11/12)). It never refuses the Start: node.toml missing, untrusted or without `[frontend]` writes no
/// such line, and CP-023 then holds no binding (its internal op refuses, fail closed).
fn node_environment(h: &Host, row: &InterimProviderUnit) -> Result<String, Refusal> {
    let mut text = if row.node_environment.is_empty() {
        String::new()
    } else {
        let node = read_node(h)?;
        row.node_environment(&node.bmc)
            .map_err(|e| Refusal::refused(format!("Start of {} is refused: {e}", row.instance)))?
    };
    if row.instance == "cp-023" {
        // SEAM-14 INV-AUZ-15: the binding comes from the root-owned node.toml only, never from the request
        match read_node(h) {
            Ok(node) => text.push_str(&frontend_environment(row.instance, node.frontend.as_ref())),
            Err(r) => {
                tracing::info!(svc = "agent", instance = "nv-stx-helper", origin = "core", f.unit = row.service,
                    f.detail = %r.detail, "drain-queue: no frontend binding in CP-023's drop-in (node.toml unread)");
            }
        }
    }
    Ok(text)
}

/// The root-owned `/etc/nv-stx/node.toml`, parsed: a regular file of root's, neither group- nor other-writable and at
/// most [`MAX_BOOTSTRAP_BYTES`].
fn read_node(h: &Host) -> Result<NodeBootstrap, Refusal> {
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
    NodeBootstrap::parse(&text).map_err(|e| Refusal::refused(format!("/etc/nv-stx/node.toml: {e}")))
}

/// The address the helper writes as `NVSTX_CP020_FAST_ADDR` into the service drop-in of a row with a fast listener
/// ([`InterimProviderUnit::fast_listener`], cp-020; S4.21, XO decision (b)): the first `[management] bind` IP of
/// node.toml with the listener-registry row's default port ([`NodeBootstrap::cp020_fast_addr`]), never a literal.
/// node.toml is read for this value only, never as start authority: when it is missing, untrusted or invalid (a
/// wildcard bind is refused at parse), or the row has no port, there is no address, the drop-in carries no such line
/// and CP-020 serves no fast listener (its route answers `ERR_FEATURE_DISABLED`); logged at info with the reason.
fn fast_addr(h: &Host, unit: &InterimProviderUnit) -> Option<std::net::SocketAddr> {
    let name = unit.fast_listener?;
    let no_line = |reason: &str| {
        tracing::info!(
            svc = "agent",
            instance = "nv-stx-helper",
            origin = "core",
            f.unit = unit.service,
            f.listener = name,
            f.reason = reason,
            "drain-queue: no fast-listener address in the service drop-in; the provider serves no fast listener"
        );
    };
    // SEAM-12 INV-NET-01: the registry row's explicit port, never 0
    let Some(port) = nv_stx_net::registry::listener_by_name(name)
        .and_then(|l| l.default_port)
        .filter(|p| *p != 0)
    else {
        no_line("the listener-registry row has no default port");
        return None;
    };
    let node = match read_node(h) {
        Ok(node) => node,
        Err(r) => {
            no_line(&r.detail);
            return None;
        }
    };
    let addr = node.cp020_fast_addr(port);
    if addr.is_none() {
        no_line("node.toml has no usable [management] bind");
    }
    addr
}

/// The admitted release of `unit`'s instance (R-D; `release.rs`), keyed by the row's entrypoint. The one source of
/// both the `expected_release` comparison and the drop-in's `NVSTX_PROVIDER_RELEASE_DIGEST`.
pub(crate) fn admitted_release(
    h: &Host,
    unit: &InterimProviderUnit,
) -> Result<ArtifactDigest, Refusal> {
    release::admitted_release(
        &ReleaseRoot {
            root: &h.root,
            root_path: &h.root_path,
            state: &CARD_STATE,
            owner_uid: h.root_uid,
        },
        (unit.instance, unit.entrypoint),
    )
    .map_err(|e| Refusal::refused(format!("{} has no admitted release: {e}", unit.instance)))
}

/// The authority of a provider `UnitControl` (module doc, step 4): every condition must hold, or the request is
/// refused naming the first that does not.
pub(crate) fn authorize(
    h: &Host,
    agent: &AgentIds,
    req: &HelperRequest,
    journal: &mut dyn JournalSource,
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
    // S5.8 slice 9: the HAProxy frontend unit has its own rule, Reload only ([`authorize_frontend`])
    if unit.as_str() == FRONTEND_UNIT {
        return authorize_frontend(req, journal);
    }
    // CP-001 / S4.23 T2 (b) P2: the storage release's worker plumbing has its own rule, Start only
    // ([`authorize_worker_unit`])
    if let Some(worker) = STORAGE_WORKER_UNITS.iter().find(|u| **u == unit.as_str()) {
        return authorize_worker_unit(h, agent, req, worker, journal);
    }
    // a role unit of the compiled set has its own rule (module doc, step 4)
    if let Some(role) = role_unit(unit.as_str()) {
        return authorize_role(h, agent, req, role, journal);
    }
    // SEAM-19 INV-DEP-34: only nv-stx-provider@<hostable instance>.socket, closed charset, and only the socket of a
    // compiled provider-unit row (or a role unit of the compiled set, above); no other unit
    let (Some(instance), Some(row)) = (
        provider_run::provider_socket_instance(unit.as_str()),
        interim_provider_unit(unit.as_str()),
    ) else {
        return Err(Refusal::refused(format!(
            "unit {} is not nv-stx-provider@<instance>.socket of a hostable provider instance with a compiled unit row, so it is not a provider socket the helper may control",
            unit.as_str()
        )));
    };
    if !matches!(op, UnitOp::Start | UnitOp::Stop) {
        return Err(Refusal::refused(format!(
            "op {} is not start or stop",
            op.as_str()
        )));
    }
    // SEAM-19 INV-DEP-34: a provider's identity is its account and admitted release, never a launch token
    if instance_token.is_some() {
        return Err(Refusal::refused(
            "an instance_token is not accepted for a provider socket",
        ));
    }
    let i = row.instance;
    // the helper reads the journal itself: the agent's word is never the authority (decision 2)
    let fold = match journal.installations() {
        Ok(fold) => fold,
        // SEAM-19 INV-DEP-34: a provider can always be stopped (A2); an unreadable journal is when an operator may
        // need it most, so Stop skips the binding and the epoch there, never the unit rule above; Start fails closed
        // (whether the journal holds a record of the instance is unknown)
        Err(r) if matches!(op, UnitOp::Stop) => {
            tracing::warn!(svc = "agent", instance = "nv-stx-helper", origin = "core", f.unit = unit.as_str(),
                f.journal_seq = req.journal_seq, f.transient = r.transient, f.detail = %r.detail,
                "drain-queue: the host journal cannot be read whole; Stop proceeds without the record binding");
            return Ok(Plan::Stop(row));
        }
        Err(r) => return Err(r),
    };
    // the merged rule (#1931 with #1808): an instance the journal has never recorded keeps the interim node.toml rule
    if fold.deciding(i).is_none() {
        return authorize_unrecorded(h, agent, req, row, journal);
    }
    let seq = req.journal_seq;
    let Some(rec) = fold.at(seq) else {
        return Err(Refusal::refused(format!(
            "journal_seq {seq} names no 0x8032 installation record (missing, or a record of another type)"
        )));
    };
    // a plugin installation's record (key 2 "plugin") is never a provider unit's: it never names this instance
    if rec.instance.hosted() != Some(instance) {
        return Err(Refusal::refused(format!(
            "unit instance {i} is not the instance {} of the 0x8032 record at journal_seq {seq}",
            rec.instance.as_str()
        )));
    }
    // A2: a stale journal_seq is refused; the record must still be the instance's deciding record (its current
    // installation's latest, S2.2 task 5d-b: a replaced installation's newer disable or removal never supersedes it)
    match fold.deciding(i) {
        Some((deciding, _)) if deciding == seq => {}
        Some((deciding, _)) => {
            return Err(Refusal::refused(format!(
                "the 0x8032 record at journal_seq {seq} is superseded by the record at seq {deciding} for {i}"
            )));
        }
        None => {
            return Err(Refusal::refused(format!(
                "journal_seq {seq} names no 0x8032 installation record"
            )));
        }
    }
    if matches!(op, UnitOp::Stop) {
        // A2: a provider can always be stopped unless its deciding record says it runs
        if provider_run::runs(rec) {
            return Err(Refusal::refused(format!(
                "Stop of {i} is refused: its latest 0x8032 record (seq {seq}) is active and enabled"
            )));
        }
        return Ok(Plan::Stop(row));
    }
    // SEAM-19 INV-DEP-07: Start only on an active, enabled record
    if !provider_run::runs(rec) {
        return Err(Refusal::refused(format!(
            "Start of {i} needs an active, enabled 0x8032 record; the record at seq {seq} is {}",
            match rec.state {
                InstallationState::Active => "active but not enabled",
                s => s.name(),
            }
        )));
    }
    if expected_release.0 != rec.artifact {
        return Err(Refusal::refused(format!(
            "expected_release is not the release of the 0x8032 record at seq {seq}"
        )));
    }
    let release = admitted_release(h, row)?;
    if release != *expected_release {
        return Err(Refusal::refused(format!(
            "expected_release is not the admitted release {release}"
        )));
    }
    // INV-DEP-34 helper: a stale expected_development_epoch is refused (the same journal read as the binding)
    let persisted = journal.persisted()?;
    if persisted != req.expected_development_epoch {
        return Err(Refusal::refused(format!(
            "expected_development_epoch {} is not the persisted epoch {}",
            req.expected_development_epoch.get(),
            persisted.get()
        )));
    }
    let (user, group) = start_account(h, row)?;
    let owners = Owners {
        root_uid: h.root_uid,
        root_gid: h.root_gid,
        agent_uid: agent.uid,
    };
    // A3: the release's own provider entrypoint, checked whole (manifest bound to the digest, one service entrypoint
    // below bin/, listed 0555, resolved beneath the release tree with no symlink) ...
    let exec_start = exec_start::provider_exec_start(&h.root, &owners, &release)?;
    // ... and it must be the one the row's drop-in names, so the file A3 checked is the file that runs
    let row_exec = format!(
        "{INTERIM_RELEASES_DIR}/{}/bin/{}",
        release_hex(&release),
        row.entrypoint
    );
    if exec_start != row_exec {
        return Err(Refusal::refused(format!(
            "the release's provider entrypoint {exec_start} is not {row_exec}, the compiled entrypoint of {i}'s provider unit"
        )));
    }
    Ok(Plan::Start {
        unit: row,
        release,
        host_uid: host_uid(h, agent, row)?,
        agent_uid: agent.uid,
        user,
        group,
        node_env: node_environment(h, row)?,
    })
}

/// The interim authority for an instance with no `0x8032` record ever (#1808; nv-stx-59's rulings (2), (a) and (b)):
/// `Stop` needs only the unit and a valid request (it does not check hosted, the release or the epoch, so a provider
/// can always be stopped); `Start` needs the instance in `[providers] hosted`, its admitted release equal to
/// `expected_release`, the persisted epoch and its service account. `journal_seq` binds nothing here.
fn authorize_unrecorded(
    h: &Host,
    agent: &AgentIds,
    req: &HelperRequest,
    row: &'static InterimProviderUnit,
    journal: &mut dyn JournalSource,
) -> Result<Plan, Refusal> {
    let HelperAction::UnitControl {
        op,
        expected_release,
        ..
    } = &req.action
    else {
        return Err(Refusal::refused(
            "the request is not a unit_control request",
        ));
    };
    if matches!(op, UnitOp::Stop) {
        return Ok(Plan::Stop(row));
    }
    // SEAM-19 INV-DEP-07: with no installation record, only node.toml's interim [providers] lets an instance start
    if !hosted(h, row.instance)? {
        return Err(Refusal::refused(format!(
            "{} is not in [providers] hosted of /etc/nv-stx/node.toml",
            row.instance
        )));
    }
    let release = admitted_release(h, row)?;
    if *expected_release != release {
        return Err(Refusal::refused(format!(
            "expected_release is not the admitted release {release}"
        )));
    }
    // INV-DEP-34 helper: a stale expected_development_epoch is refused
    let persisted = journal.persisted()?;
    if persisted != req.expected_development_epoch {
        return Err(Refusal::refused(format!(
            "expected_development_epoch {} is not the persisted epoch {}",
            req.expected_development_epoch.get(),
            persisted.get()
        )));
    }
    let (user, group) = start_account(h, row)?;
    Ok(Plan::Start {
        unit: row,
        release,
        host_uid: host_uid(h, agent, row)?,
        agent_uid: agent.uid,
        user,
        group,
        node_env: node_environment(h, row)?,
    })
}

/// The authority of a role-unit `UnitControl` (module doc, step 4; SEAM-19 §3.6, §3.7): the unit a row of
/// [`ROLE_UNITS`]; `Start` or `Restart` with an instance token, `expected_release` equal to the role's admitted release
/// (`roles/<role>/active`, §3.9) and the persisted epoch; `Stop` with no token and nothing else: it reads no journal and
/// checks neither the epoch nor `expected_release`, so a role unit can always be stopped (the co-owners' Stop
/// ruling, Q-c, 13 Nov 2026). Every other op is refused, and so is a token on `Stop`. A start or restart of an
/// [`Activation::Required`] row (every row) must have a `journal_seq` naming the role's current `active`
/// `RoleActivation` record ([`current_activation`]).
pub(crate) fn authorize_role(
    h: &Host,
    agent: &AgentIds,
    req: &HelperRequest,
    row: &'static RoleUnit,
    journal: &mut dyn JournalSource,
) -> Result<Plan, Refusal> {
    let HelperAction::UnitControl {
        op,
        expected_release,
        instance_token,
        ..
    } = &req.action
    else {
        return Err(Refusal::refused(
            "the request is not a unit_control request",
        ));
    };
    let restart = match op {
        UnitOp::Start => false,
        UnitOp::Restart => true,
        UnitOp::Stop => {
            // a token is carried only by a role unit's start or restart (SEAM-19 §3.6)
            if instance_token.is_some() {
                return Err(Refusal::refused(format!(
                    "an instance_token is accepted only with start or restart of {}, not stop",
                    row.unit
                )));
            }
            // a role unit can always be stopped (the co-owners' ruling Q-c, 13 November 2026): Stop reads no journal
            // and checks neither the epoch nor expected_release; the compiled row above is its whole rule. A metadata
            // member is the exception (OQ-D0-17 (B) slice 3, review L3): stopping it can drop PD's or TiKV's quorum,
            // so it is stopped only under the quorum-gated roll's own journal state
            if is_meta_role(row) {
                gated_meta_stop(req, row, journal)?;
            }
            return Ok(Plan::RoleStop(row));
        }
        other => {
            return Err(Refusal::refused(format!(
                "op {} is not start, restart or stop of role unit {}",
                other.as_str(),
                row.unit
            )));
        }
    };
    // every start or restart of a role unit carries a fresh per-launch token (SEAM-19 §3.7)
    let Some(token) = instance_token else {
        return Err(Refusal::refused(format!(
            "{} of role unit {} needs an instance_token (SEAM-19 §3.7)",
            op.as_str(),
            row.unit
        )));
    };
    let release = release::admitted_role_release(
        &ReleaseRoot {
            root: &h.root,
            root_path: &h.root_path,
            state: &CARD_STATE,
            owner_uid: h.root_uid,
        },
        (row.role, row.entrypoint),
    )
    .map_err(|e| Refusal::refused(format!("role {} has no admitted release: {e}", row.role)))?;
    if release != *expected_release {
        return Err(Refusal::refused(format!(
            "expected_release is not the admitted release {release} of role {}",
            row.role
        )));
    }
    // a stale expected_development_epoch is refused (§3.6 helper rules)
    persisted_epoch(req, journal)?;
    match row.activation {
        Activation::Required => current_activation(h, agent, req, row, &release, journal)?,
    }
    // OQ-D0-17 (B) slice 3, review L4: a metadata member never starts without its rendered budget
    if is_meta_role(row) {
        preset_rendered(h, row.unit)?;
    }
    tracing::info!(
        svc = "agent",
        instance = "nv-stx-helper",
        origin = "core",
        role = row.role,
        f.unit = row.unit,
        f.op = op.as_str(),
        "drain-queue: role launch under its journalled activation"
    );
    Ok(Plan::RoleLaunch {
        unit: row,
        restart,
        release,
        token: token.clone(),
    })
}

/// The authority of a `UnitControl` naming [`FRONTEND_UNIT`] (S5.8 slice 9; SEAM-19 §3.5 `ExecReload=`, §3.6
/// `UnitOp::Reload`; SEAM-12 §3.10.4): `Reload` only, with no instance token, an all-zero `expected_release` (HAProxy
/// is a third-party runtime with no admitted nv-stx release) and the persisted epoch. `Start`, `Stop`, `Restart` and
/// `ReloadDropins` are refused: the agent's frontend reconciler only ever asks a running HAProxy to re-read its
/// configuration, and what runs is the unit's own business.
fn authorize_frontend(
    req: &HelperRequest,
    journal: &mut dyn JournalSource,
) -> Result<Plan, Refusal> {
    let HelperAction::UnitControl {
        op,
        expected_release,
        instance_token,
        ..
    } = &req.action
    else {
        return Err(Refusal::refused(
            "the request is not a unit_control request",
        ));
    };
    // SEAM-19 INV-DEP-34: one verb on one compiled unit, never a start, stop or restart of it
    if *op != UnitOp::Reload {
        return Err(Refusal::refused(format!(
            "op {} is not reload: {FRONTEND_UNIT} accepts reload only",
            op.as_str()
        )));
    }
    if instance_token.is_some() {
        return Err(Refusal::refused(format!(
            "an instance_token is not accepted for {FRONTEND_UNIT}"
        )));
    }
    if expected_release.0 != [0; 32] {
        return Err(Refusal::refused(format!(
            "expected_release must be all zero for {FRONTEND_UNIT}: it has no admitted nv-stx release"
        )));
    }
    persisted_epoch(req, journal)?;
    Ok(Plan::FrontendReload)
}

/// The authority of a `UnitControl` naming one of [`STORAGE_WORKER_UNITS`] (CP-001 / S4.23 T2 (b) P2; the storage
/// release's worker plumbing, installed not enabled by its `InstallRelease`, S4.23 T2 P3): `Start` only, with no
/// instance token, `expected_release` equal to the storage role's admitted release (the release that installed the
/// units) and the persisted epoch, and a `journal_seq` naming storage's current `active` `RoleActivation` record (the
/// role launch's own binding, [`current_activation`]). `Stop`, `Restart`, `Reload` and `ReloadDropins` are refused: the
/// agent only ever starts them before a storage launch, and a start of an active unit is systemd's no-op.
fn authorize_worker_unit(
    h: &Host,
    agent: &AgentIds,
    req: &HelperRequest,
    unit: &'static str,
    journal: &mut dyn JournalSource,
) -> Result<Plan, Refusal> {
    let HelperAction::UnitControl {
        op,
        expected_release,
        instance_token,
        ..
    } = &req.action
    else {
        return Err(Refusal::refused(
            "the request is not a unit_control request",
        ));
    };
    // SEAM-19 INV-DEP-34: one verb on a compiled unit, never a stop or restart of it
    if *op != UnitOp::Start {
        return Err(Refusal::refused(format!(
            "op {} is not start: {unit} accepts start only",
            op.as_str()
        )));
    }
    if instance_token.is_some() {
        return Err(Refusal::refused(format!(
            "an instance_token is not accepted for {unit}"
        )));
    }
    let Some(row) = role_row(ServiceRole::Storage) else {
        return Err(Refusal::refused("the storage role has no compiled row"));
    };
    let release = release::admitted_role_release(
        &ReleaseRoot {
            root: &h.root,
            root_path: &h.root_path,
            state: &CARD_STATE,
            owner_uid: h.root_uid,
        },
        (row.role, row.entrypoint),
    )
    .map_err(|e| Refusal::refused(format!("role {} has no admitted release: {e}", row.role)))?;
    if release != *expected_release {
        return Err(Refusal::refused(format!(
            "expected_release is not the admitted release {release} of role {}",
            row.role
        )));
    }
    persisted_epoch(req, journal)?;
    // bound as the storage launch it precedes is: to storage's current active record
    current_activation(h, agent, req, row, &release, journal)?;
    tracing::info!(
        svc = "agent",
        instance = "nv-stx-helper",
        origin = "core",
        f.unit = unit,
        "drain-queue: storage worker unit start under storage's journalled activation"
    );
    Ok(Plan::WorkerStart(unit))
}

/// Whether `row` is a metadata member's (the third-party-runtime TiKV store or PD member, OQ-D0-17 (B)).
fn is_meta_role(row: &RoleUnit) -> bool {
    matches!(
        row.service_role,
        ServiceRole::MetadataTikv | ServiceRole::MetadataPd
    )
}

/// The rule of a metadata member's `Stop` (OQ-D0-17 (B) slice 3, review L3): the helper has no view of PD, so the
/// quorum gate stays in the agent, and the helper refuses every stop the gate did not pass. The request's
/// `journal_seq` must name the role's latest `RoleActivation` record, in state `activating`: the install/restart
/// boundary, which only the agent's roll journals, after its quorum gate and drain. The epoch must be the persisted
/// one. Anything else (no record, an `active` or `failed` record, a superseded one) is refused with nothing stopped.
fn gated_meta_stop(
    req: &HelperRequest,
    row: &RoleUnit,
    journal: &mut dyn JournalSource,
) -> Result<(), Refusal> {
    persisted_epoch(req, journal)?;
    let folds = journal.role_activations()?;
    let last = folds.get(&row.service_role.code()).map(|f| &f.last);
    match last {
        Some(l) if l.seq == req.journal_seq && l.record.state == ActivationState::Activating => {
            Ok(())
        }
        _ => Err(Refusal::refused(format!(
            "stop of metadata member {} needs journal_seq naming role {}'s current activating RoleActivation record \
             (only the agent's quorum-gated roll journals one); journal_seq {} does not",
            row.unit, row.role, req.journal_seq
        ))),
    }
}

/// The rule of a metadata member's `Start` or `Restart` (OQ-D0-17 (B) slice 3, review L4): its budget drop-in
/// (`/usr/local/lib/systemd/system/<unit>.d/50-nv-stx-preset.conf`, which `install_unit` writes) must be rendered, so
/// its memory, CPU, `TasksMax` and `LimitNOFILE` never come from nothing. A missing file, or one that is not the
/// renderer's (its stamp line), is refused with nothing started.
fn preset_rendered(h: &Host, unit: &str) -> Result<(), Refusal> {
    let file = nv_stx_config::preset::PRESET_DROPIN;
    let dir = format!("{unit}.d");
    let text = match fsview::open_dir(&h.root, UNIT_DIR_REL)
        .and_then(|units| fsview::open_dir(&units, &dir))
    {
        Ok(d) => read_beneath(&d, file)?,
        Err(_) => None,
    };
    match text {
        Some(t) if t.starts_with(b"# nv-stx preset=") => Ok(()),
        _ => Err(Refusal::refused(format!(
            "{unit} has no rendered {dir}/{file}: a metadata member is started only under its budget"
        ))),
    }
}

/// The request's `expected_development_epoch` must be the persisted one (§3.6 helper rules); an unreadable journal
/// is the source's own refusal (fail closed).
fn persisted_epoch(req: &HelperRequest, journal: &mut dyn JournalSource) -> Result<(), Refusal> {
    let persisted = journal.persisted()?;
    if persisted != req.expected_development_epoch {
        return Err(Refusal::refused(format!(
            "expected_development_epoch {} is not the persisted epoch {}",
            req.expected_development_epoch.get(),
            persisted.get()
        )));
    }
    Ok(())
}

/// The co-owners' Q-a and ruling 2 (C3): a role start's or restart's `journal_seq` must name the role's current
/// `active` `RoleActivation` record (its last `active` record, read by the helper itself), whose artifact must be the
/// admitted release `roles/<role>/active` names and whose generation must be `roles/<role>/generation`. An
/// `activating` or `failed` record, a superseded `active` record and a link or generation the record does not match
/// (a partial switch included) are refused: a start never passes on `activating`.
///
/// **The adopted link** (a row with [`RoleUnit::adopts_link`], storage and lb; the XO's q134, change 1): with no
/// `roles/<role>/generation` file, the role's `active` record of generation 1 whose artifact is the release the link
/// names (checked above) passes, as the record the agent's start journalled for a link written before the role was
/// activated. No activation ran through this helper for that record, so the role-eligibility signal
/// `ActivateGeneration` checks (`install::role_eligible`) is checked here instead. Any other generation with no file,
/// and any file that is not the record's generation, is refused as before; kms never takes this branch.
fn current_activation(
    h: &Host,
    agent: &AgentIds,
    req: &HelperRequest,
    row: &RoleUnit,
    release: &ArtifactDigest,
    journal: &mut dyn JournalSource,
) -> Result<(), Refusal> {
    let seq = req.journal_seq;
    let role = row.role;
    let folds = journal.role_activations()?;
    let Some(active) = folds
        .get(&row.service_role.code())
        .and_then(|f| f.last_active.as_ref())
    else {
        return Err(Refusal::refused(format!(
            "journal_seq {seq} names no active RoleActivation record: role {role} was never activated"
        )));
    };
    if active.seq != seq {
        return Err(Refusal::refused(format!(
            "journal_seq {seq} is not role {role}'s current active RoleActivation record (seq {})",
            active.seq
        )));
    }
    if active.record.artifact != *release {
        return Err(Refusal::refused(format!(
            "the active RoleActivation record at seq {seq} is not the release roles/{role}/active names"
        )));
    }
    let owners = Owners {
        root_uid: h.root_uid,
        root_gid: h.root_gid,
        agent_uid: agent.uid,
    };
    let on_disk = install::role_generation(&h.root, &owners, role)?;
    let want = active.record.generation.get();
    if row.adopts_link && on_disk.is_none() && want == 1 {
        // the adopted link's record binds the start; no activation checked eligibility, so it is checked here
        install::role_eligible(&h.root, &owners, row)?;
        return Ok(());
    }
    if on_disk != Some(want) {
        return Err(Refusal::refused(format!(
            "roles/{role}/generation is {}, not generation {want} of the active RoleActivation record at seq {seq}",
            on_disk.map_or_else(|| "absent".to_owned(), |g| g.to_string())
        )));
    }
    Ok(())
}

/// The row of `role` if an activation verb may name it: an activated role (the co-owners' Q2 lift and the XO's q134:
/// kms and storage; S4.22: lb; OQ-D0-17 (B): metadata-tikv and metadata-pd; the parser already refused every other
/// role, checked again here) whose compiled row is
/// [`Activation::Required`]. Reads no journal, so any other role is refused before any journal read or write.
fn activatable_role(role: ServiceRole) -> Result<&'static RoleUnit, Refusal> {
    role_row(role)
        .filter(|r| r.activation == Activation::Required && role_activation::activated(role))
        .ok_or_else(|| {
            Refusal::refused(format!(
                "role {role:?} is reserved: only kms, storage, lb, metadata-tikv and metadata-pd are activated"
            ))
        })
}

/// The authority of `ActivateGeneration` for a role (the co-owners' Q2 lift; ruling 2): an activated role with a
/// compiled row, and at the request's `journal_seq` the role's latest `RoleActivation` record, `activating`, with the
/// request's `artifact`. Returns the row, the record's generation, which `install::activate_role` writes, and the
/// release of the role's standing `active` record when that record is generation 1 (`install::activate_role`'s adopted
/// link, which only a row with `adopts_link` reads).
fn authorize_role_activation(
    req: &HelperRequest,
    role: ServiceRole,
    artifact: &ArtifactDigest,
    journal: &mut dyn JournalSource,
) -> Result<(&'static RoleUnit, u64, Option<ArtifactDigest>), Refusal> {
    let row = activatable_role(role)?;
    let seq = req.journal_seq;
    let folds = journal.role_activations()?;
    let fold = folds.get(&role.code());
    let standing_g1 = fold
        .and_then(|f| f.last_active.as_ref())
        .filter(|a| a.record.generation.get() == 1)
        .map(|a| a.record.artifact);
    let Some(last) = fold.map(|f| &f.last) else {
        return Err(Refusal::refused(format!(
            "journal_seq {seq} names no RoleActivation record of role {}",
            row.role
        )));
    };
    if last.seq != seq {
        return Err(Refusal::refused(format!(
            "journal_seq {seq} is not role {}'s latest RoleActivation record (seq {})",
            row.role, last.seq
        )));
    }
    if last.record.state != ActivationState::Activating {
        return Err(Refusal::refused(format!(
            "the RoleActivation record at journal_seq {seq} is {}, not activating",
            last.record.state.name()
        )));
    }
    if last.record.artifact != *artifact {
        return Err(Refusal::refused(format!(
            "artifact is not the release of the activating RoleActivation record at journal_seq {seq}"
        )));
    }
    Ok((row, last.record.generation.get(), standing_g1))
}

/// `release` as 64 lowercase hex, the form the providers parse and the release directory's name.
fn release_hex(release: &ArtifactDigest) -> String {
    release
        .to_string()
        .strip_prefix("sha256:")
        .unwrap_or_default()
        .to_owned()
}

/// The service drop-in's exact text (`InterimProviderUnit::service_dropin`): the one `ExecStart=` (the row's
/// entrypoint under the admitted release's directory), the service account from the compiled table, the admitted
/// release (64 lowercase hex, the form the providers parse), the host account's uid, the row's fixed environment and
/// its checked node.toml settings (`node_env`, S4.28 R2b) and,
/// for a row with a fast listener, its node.toml address ([`fast_addr`]), nothing from the request.
#[allow(clippy::too_many_arguments)] // the row, the release, two uids, the account, then node.toml's two inputs
pub(crate) fn service_dropin(
    unit: &InterimProviderUnit,
    release: &ArtifactDigest,
    host_uid: u32,
    agent_uid: u32,
    user: &str,
    group: &str,
    node_env: &str,
    fast_addr: Option<std::net::SocketAddr>,
) -> String {
    unit.rendered_service_dropin(
        &release_hex(release),
        host_uid,
        agent_uid,
        user,
        group,
        node_env,
        fast_addr,
    )
}

/// The socket drop-in's exact text: the row's fixed constants (§3.9).
pub(crate) fn socket_dropin(unit: &InterimProviderUnit) -> String {
    unit.socket_dropin()
}

/// A directory the drop-ins may go beneath: root-owned and not group- or other-writable.
fn trusted_dir(h: &Host, fd: &OwnedFd, what: &str) -> Result<(), Refusal> {
    let m = fsview::meta(fd).map_err(|e| errno(what, e))?;
    if m.kind != Kind::Directory || m.uid != h.root_uid || m.group_writable() || m.other_writable()
    {
        return Err(Refusal::refused(format!(
            "{what} is not a root-owned, non-writable directory"
        )));
    }
    Ok(())
}

/// Opens [`UNIT_DIR_REL`] beneath the root one component at a time, creating each missing component (`mkdirat`
/// beneath its parent's descriptor, then `fchmod` 0755; the helper runs as root, so it is root-owned): a card whose
/// image has no `/usr/local/lib/systemd` still takes its drop-ins (fsp01, 10 November 2026). Every component, existing
/// or created, passes [`trusted_dir`]; a symlink or a non-directory in its place is refused, never followed
/// (`fsview::open_dir`: `RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS`, `O_NOFOLLOW`).
fn unit_dir(h: &Host) -> Result<OwnedFd, Refusal> {
    let mut dir: Option<OwnedFd> = None;
    for (path, name) in fsview::prefixes(UNIT_DIR_REL).zip(UNIT_DIR_REL.split('/')) {
        let parent = dir.as_ref().unwrap_or(&h.root);
        let created = match rustix::fs::mkdirat(parent, name, Mode::from_raw_mode(0o755)) {
            Ok(()) => true,
            Err(Errno::EXIST) => false,
            Err(e) => return Err(errno(path, e)),
        };
        // INV-DEP-34 helper: an existing symlink or non-directory component is refused, never followed
        let fd = match fsview::open_dir(parent, name) {
            Ok(fd) => fd,
            Err(Errno::NOTDIR | Errno::LOOP) => {
                return Err(Refusal::refused(format!(
                    "{path} is not a root-owned, non-writable directory"
                )));
            }
            Err(e) => return Err(errno(path, e)),
        };
        if created {
            rustix::fs::fchmod(&fd, Mode::from_raw_mode(0o755)).map_err(|e| errno(path, e))?;
        }
        trusted_dir(h, &fd, path)?;
        dir = Some(fd);
    }
    dir.ok_or_else(|| Refusal::refused("the unit directory path is empty"))
}

/// Writes `<unit>.d/50-nv-stx.conf` beside the units ([`write_dropin_named`]).
fn write_dropin(h: &Host, unit: &str, text: &str) -> Result<(), Refusal> {
    write_dropin_named(h, unit, DROPIN, text)
}

/// Writes `<unit>.d/<file>` beside the units: every component of the unit directory ([`unit_dir`]) and the `.d/`
/// directory must be root-owned and not group- or other-writable; the file is root 0644, written through a temporary
/// name, `fsync`ed, renamed, and the directory `fsync`ed. `unit` and `file` are compiled names, never request text.
pub(crate) fn write_dropin_named(
    h: &Host,
    unit: &str,
    file: &str,
    text: &str,
) -> Result<(), Refusal> {
    let trusted = |fd: &OwnedFd, what: &str| trusted_dir(h, fd, what);
    let units = unit_dir(h)?;
    let d = format!("{unit}.d");
    match rustix::fs::mkdirat(&units, d.as_str(), Mode::from_raw_mode(0o755)) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(e) => return Err(errno(&d, e)),
    }
    let dir = fsview::open_dir(&units, &d).map_err(|e| errno(&d, e))?;
    trusted(&dir, &d)?;
    queue::write_atomic(&dir, file, text.as_bytes(), 0o644, None)
}

/// Writes the unit file `name` beside the units ([`unit_dir`]): root 0644 through a temporary name, `fsync` and rename
/// (`queue::write_atomic`), and only when its bytes differ from `text`, so a Start that changes nothing rewrites
/// nothing. `name` and `text` are compiled ([`InterimMgmtSocket`]), never request text.
fn write_unit_file(h: &Host, name: &str, text: &str) -> Result<(), Refusal> {
    let units = unit_dir(h)?;
    if read_beneath(&units, name)?.as_deref() == Some(text.as_bytes()) {
        return Ok(());
    }
    queue::write_atomic(&units, name, text.as_bytes(), 0o644, None)
}

/// Whether the unit file `name` may be beside the units: `false` only when the unit directory or the file is
/// certainly absent (a unit systemd never loaded cannot be stopped, and `systemctl stop` of it fails); any other
/// answer is `true`, so a socket that may listen is always stopped.
fn unit_file_may_exist(h: &Host, name: &str) -> bool {
    let units = match fsview::open_dir(&h.root, UNIT_DIR_REL) {
        Ok(d) => d,
        Err(Errno::NOENT) => return false,
        Err(_) => return true,
    };
    !matches!(
        rustix::fs::statat(&units, name, AtFlags::SYMLINK_NOFOLLOW),
        Err(Errno::NOENT)
    )
}

/// Reads `rel` beneath `dir`, or `None` when it does not exist (at most 64 KiB).
fn read_beneath(dir: &OwnedFd, rel: &str) -> Result<Option<Vec<u8>>, Refusal> {
    const MAX: u64 = 64 * 1024;
    let fd = match fsview::open_file(dir, rel) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(e) => return Err(errno(rel, e)),
    };
    let bytes = fsview::read_bounded(fd, MAX).map_err(|e| errno(rel, e))?;
    if bytes.len() as u64 > MAX {
        return Err(Refusal::refused(format!("{rel} is over {MAX} bytes")));
    }
    Ok(Some(bytes))
}

/// Reads the current `<unit>.d/50-nv-stx.conf`, or `None` when there is none yet.
fn read_dropin(h: &Host, unit: &str) -> Result<Option<Vec<u8>>, Refusal> {
    read_beneath(&unit_dir(h)?, &format!("{unit}.d/{DROPIN}"))
}

/// [`LAUNCH_DIR`], opened beneath `/run/nv-stx/helper` (root-owned, not group- or other-writable) and created when
/// missing; it must be a root-owned directory of mode exactly 0700. A symlink or non-directory in its place is
/// refused, never followed.
fn launch_dir(h: &Host) -> Result<OwnedFd, Refusal> {
    let helper = fsview::open_dir(&h.root, HELPER_REL).map_err(|e| errno(HELPER_REL, e))?;
    trusted_dir(h, &helper, "/run/nv-stx/helper")?;
    let name = LAUNCH_DIR.rsplit('/').next().unwrap_or(LAUNCH_DIR);
    let created = match rustix::fs::mkdirat(&helper, name, Mode::from_raw_mode(0o700)) {
        Ok(()) => true,
        Err(Errno::EXIST) => false,
        Err(e) => return Err(errno(LAUNCH_DIR, e)),
    };
    let fd = match fsview::open_dir(&helper, name) {
        Ok(fd) => fd,
        Err(Errno::NOTDIR | Errno::LOOP) => {
            return Err(Refusal::refused(format!(
                "{LAUNCH_DIR} is not a root-only directory"
            )));
        }
        Err(e) => return Err(errno(LAUNCH_DIR, e)),
    };
    if created {
        rustix::fs::fchmod(&fd, Mode::from_raw_mode(0o700)).map_err(|e| errno(LAUNCH_DIR, e))?;
    }
    let m = fsview::meta(&fd).map_err(|e| errno(LAUNCH_DIR, e))?;
    if m.kind != Kind::Directory || m.uid != h.root_uid || m.perm != 0o700 {
        return Err(Refusal::refused(format!(
            "{LAUNCH_DIR} is not a root-owned 0700 directory (uid {}, mode {:o})",
            m.uid, m.perm
        )));
    }
    Ok(fd)
}

/// `<unit>.d/` in systemd's runtime unit directory, created when missing: every component of
/// [`RUNTIME_UNIT_DIR_REL`] must exist (systemd made it) and, like `<unit>.d/`, be root-owned and not group- or
/// other-writable; a symlink is refused, never followed.
pub(crate) fn runtime_dropin_dir(h: &Host, unit: &str) -> Result<OwnedFd, Refusal> {
    let mut dir: Option<OwnedFd> = None;
    for (path, name) in fsview::prefixes(RUNTIME_UNIT_DIR_REL).zip(RUNTIME_UNIT_DIR_REL.split('/'))
    {
        let parent = dir.as_ref().unwrap_or(&h.root);
        let fd = match fsview::open_dir(parent, name) {
            Ok(fd) => fd,
            Err(Errno::NOTDIR | Errno::LOOP) => {
                return Err(Refusal::refused(format!(
                    "/{path} is not a root-owned, non-writable directory"
                )));
            }
            Err(e) => return Err(errno(path, e)),
        };
        trusted_dir(h, &fd, path)?;
        dir = Some(fd);
    }
    let units = dir.ok_or_else(|| Refusal::refused("the runtime unit directory path is empty"))?;
    let d = format!("{unit}.d");
    match rustix::fs::mkdirat(&units, d.as_str(), Mode::from_raw_mode(0o755)) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(e) => return Err(errno(&d, e)),
    }
    let fd = match fsview::open_dir(&units, &d) {
        Ok(fd) => fd,
        Err(Errno::NOTDIR | Errno::LOOP) => {
            return Err(Refusal::refused(format!(
                "{d} is not a root-owned, non-writable directory"
            )));
        }
        Err(e) => return Err(errno(&d, e)),
    };
    trusted_dir(h, &fd, &d)?;
    Ok(fd)
}

/// The role unit's runtime drop-in: only `EnvironmentFile=` naming its launch environment file, so the token is in
/// no unit property (`systemctl show -p Environment` is readable by every local user; an `EnvironmentFile=`'s
/// contents are not) and in no file but the root 0600 one.
pub(crate) fn token_dropin(unit: &RoleUnit) -> String {
    format!(
        "[Service]\nEnvironmentFile={LAUNCH_DIR}/{}\n",
        unit.env_file
    )
}

/// Places the launch's token: [`LAUNCH_DIR`]`/<env_file>` (root 0600, exactly `NVSTX_INSTANCE_TOKEN=<64 hex>`), then
/// the runtime drop-in [`token_dropin`] (root 0644), each through a temporary name, `fsync` and rename. A failed
/// write leaves no temporary file holding the token.
fn place_token(h: &Host, unit: &RoleUnit, token: &LaunchToken) -> Result<(), Refusal> {
    let launch = launch_dir(h)?;
    let line = format!("{INSTANCE_TOKEN_ENV}={}\n", token.env_value());
    if let Err(e) = queue::write_atomic(&launch, unit.env_file, line.as_bytes(), 0o600, None) {
        let _ = unlinkat(
            &launch,
            format!(".{}.tmp", unit.env_file).as_str(),
            AtFlags::empty(),
        );
        return Err(e);
    }
    let dir = runtime_dropin_dir(h, unit.unit)?;
    queue::write_atomic(
        &dir,
        TOKEN_DROPIN,
        token_dropin(unit).as_bytes(),
        0o644,
        None,
    )
}

/// Unlinks `name` and its temporary name beneath `rel` (a missing directory or file is nothing to remove), then
/// `fsync`s the directory.
pub(crate) fn unlink_beneath(h: &Host, rel: &str, name: &str) -> Result<(), Refusal> {
    let dir = match fsview::open_dir(&h.root, rel) {
        Ok(d) => d,
        Err(Errno::NOENT) => return Ok(()),
        Err(e) => return Err(errno(rel, e)),
    };
    for n in [name.to_owned(), format!(".{name}.tmp")] {
        match unlinkat(&dir, n.as_str(), AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(e) => return Err(errno(&format!("{rel}/{n}"), e)),
        }
    }
    rustix::fs::fsync(&dir).map_err(|e| errno(rel, e))
}

/// Removes the role unit's token: its runtime drop-in, then its launch environment file, then `systemctl
/// daemon-reload`, each tried whatever the one before did; the first failure is returned.
fn remove_token(h: &Host, unit: &RoleUnit, sys: &mut dyn Systemctl) -> Result<(), Refusal> {
    let dropin = unlink_beneath(
        h,
        &format!("{RUNTIME_UNIT_DIR_REL}/{}.d", unit.unit),
        TOKEN_DROPIN,
    );
    let file = unlink_beneath(h, LAUNCH_DIR.trim_start_matches('/'), unit.env_file);
    let reload = ran(sys.run(Call::DaemonReload), Call::DaemonReload);
    dropin.and(file).and(reload)
}

pub(crate) fn ran(s: Result<ChildStatus, Refusal>, call: Call) -> Result<(), Refusal> {
    match s? {
        ChildStatus::Exited(0) => Ok(()),
        other => Err(Refusal::transient(format!(
            "{:?} ended {other:?}",
            call.argv()
        ))),
    }
}

/// Before a role unit's start or restart (nv-stx3's SEAM-19 ruling Q4, EX-D0-08 PR 2): for a row of the compiled
/// `ROLE_TMPFILES`, the active release `release` (the one `roles/<role>/active` names, resolved at authorization) has
/// its installed [`RELEASE_ROLE_TMPFILES`] re-checked by `install::active_role_tmpfiles` against the same entry of that
/// release's pinned manifest and with the InstallRelease validator, then `systemd-tmpfiles --create` runs on that one
/// file ([`Call::RoleTmpfiles`]). A release whose manifest lists no fragment (built before it) applies nothing. A
/// refused fragment (listed but missing, present but unlisted, a digest or rule mismatch) or a failed run refuses the
/// start.
fn role_directories(
    h: &Host,
    unit: &RoleUnit,
    release: &ArtifactDigest,
    sys: &mut dyn Systemctl,
) -> Result<(), Refusal> {
    let Some(row) = role_tmpfiles(unit.unit) else {
        return Ok(());
    };
    let listed = install::active_role_tmpfiles(&h.root, h.root_uid, release, row).inspect_err(|r| {
        tracing::error!(
            svc = "agent",
            instance = "nv-stx-helper",
            origin = "core",
            role = unit.role,
            f.unit = unit.unit,
            f.code = r.code,
            f.detail = %r.detail,
            "drain-queue: the active role release's tmpfiles fragment is refused; the start is refused"
        );
    })?;
    if !listed {
        tracing::info!(
            svc = "agent",
            instance = "nv-stx-helper",
            origin = "core",
            role = unit.role,
            f.unit = unit.unit,
            "drain-queue: the active role release's manifest lists no tmpfiles fragment; none applied"
        );
        return Ok(());
    }
    let call = Call::RoleTmpfiles(*release);
    ran(sys.run(call), call)
}

/// Acts on an authorized plan.
fn execute(h: &Host, plan: &Plan, sys: &mut dyn Systemctl) -> Result<String, Refusal> {
    match plan {
        Plan::Start {
            unit,
            release,
            host_uid,
            agent_uid,
            user,
            group,
            node_env,
        } => {
            // a row whose release cannot carry its account (cp-020) gets it from the helper first: the compiled line,
            // idempotent; then it must be usable exactly as a release's account is, before anything is written
            if let Some(line) = unit.helper_account {
                let call = Call::SysusersInline(line);
                ran(sys.run(call), call)?;
                service_account(&h.root, h.root_uid, unit.instance)?;
            }
            // SEAM-19 INV-DEP-34: start runs only after both drop-ins are durably in place and systemd reloaded them;
            // S4.28 R2b: a row's node.toml settings, checked at authorization, close its [Service] lines
            let fast = fast_addr(h, unit);
            let service = service_dropin(
                unit, release, *host_uid, *agent_uid, user, group, node_env, fast,
            );
            // An upgrade or reinstall rewrites the service drop-in (its ExecStart names the release); a running
            // service keeps the old one until restarted, so it is restarted only then. A Start that leaves the
            // drop-in unchanged (a socket repair) never bounces a running provider.
            let changed = match read_dropin(h, unit.service) {
                Ok(Some(old)) => old != service.as_bytes(),
                Ok(None) => false,
                Err(e) => {
                    tracing::warn!(svc = "agent", instance = "nv-stx-helper", origin = "core", f.unit = unit.service,
                        f.detail = %e.detail, "drain-queue: the service drop-in cannot be read; Start treats it as changed");
                    true
                }
            };
            // a management socket's unit file (only a compiled row's) is in place before the reload, like the drop-ins
            if let Some(m) = &unit.mgmt {
                write_unit_file(h, m.socket, &m.unit_file())?;
            }
            write_dropin(h, unit.socket, &socket_dropin(unit))?;
            write_dropin(h, unit.service, &service)?;
            ran(sys.run(Call::DaemonReload), Call::DaemonReload)?;
            // the management socket listens before the nvpv/1 socket can activate the service: a provider that
            // declares one exits 69 without it, and RestartPreventExitStatus keeps it down
            if let Some(m) = &unit.mgmt {
                let call = Call::StartMgmtSocket(m);
                ran(sys.run(call), call)?;
            }
            ran(sys.run(Call::StartSocket(unit)), Call::StartSocket(unit))?;
            if changed {
                let call = Call::TryRestartService(unit);
                ran(sys.run(call), call)?;
                return Ok(format!(
                    "{} started for release {release}; {} restarted if it was running (its drop-in changed)",
                    unit.socket, unit.service
                ));
            }
            Ok(format!("{} started for release {release}", unit.socket))
        }
        Plan::Stop(unit) => {
            // the sockets first, so neither can activate the service again, then the service if it runs; a management
            // socket whose unit file was never written was never loaded, so it is not stopped
            ran(sys.run(Call::StopSocket(unit)), Call::StopSocket(unit))?;
            if let Some(m) = unit
                .mgmt
                .as_ref()
                .filter(|m| unit_file_may_exist(h, m.socket))
            {
                let call = Call::StopMgmtSocket(m);
                ran(sys.run(call), call)?;
            }
            ran(sys.run(Call::StopService(unit)), Call::StopService(unit))?;
            Ok(format!("{} and {} stopped", unit.socket, unit.service))
        }
        Plan::RoleLaunch {
            unit,
            restart,
            release,
            token,
        } => {
            // the token reaches the launch only through the root 0600 file the runtime drop-in names (SEAM-19 §3.7);
            // the argv is fixed, and no log field, refusal, result or done-ring line carries it. The start runs only
            // after both files are durably in place and systemd reloaded the drop-in
            let call = if *restart {
                Call::RestartRole(unit)
            } else {
                Call::StartRole(unit)
            };
            // nv-stx3's ruling Q4: /run is empty after a reboot, so the role's directories are re-created before every
            // start, from the active release's own fragment only, re-checked first; a failure refuses the start
            // before the token is placed, so the unit never starts with missing directories
            role_directories(h, unit, release, sys)?;
            let launched = place_token(h, unit, token)
                .and_then(|()| ran(sys.run(Call::DaemonReload), Call::DaemonReload))
                .and_then(|()| ran(sys.run(call), call));
            if let Err(e) = launched {
                // a launch that failed leaves no token behind
                if let Err(c) = remove_token(h, unit, sys) {
                    tracing::warn!(svc = "agent", instance = "nv-stx-helper", origin = "core", f.unit = unit.unit,
                        f.detail = %c.detail, "drain-queue: the failed launch's instance token could not be removed");
                }
                return Err(e);
            }
            Ok(format!(
                "{} {} for release {release}; the launch's instance token is in its environment",
                unit.unit,
                if *restart { "restarted" } else { "started" }
            ))
        }
        Plan::RoleStop(unit) => {
            // the token goes whatever the stop did: a unit that did not stop keeps the token it was launched with, and
            // systemd cannot launch it again with one
            let stopped = ran(sys.run(Call::StopRole(unit)), Call::StopRole(unit));
            let removed = remove_token(h, unit, sys);
            stopped.and(removed)?;
            Ok(format!(
                "{} stopped; its instance token is removed",
                unit.unit
            ))
        }
        Plan::FrontendReload => {
            ran(sys.run(Call::ReloadFrontend), Call::ReloadFrontend)?;
            Ok(format!("{FRONTEND_UNIT} reloaded"))
        }
        Plan::WorkerStart(unit) => {
            let call = Call::StartWorkerUnit(unit);
            ran(sys.run(call), call)?;
            Ok(format!("{unit} started (or already active)"))
        }
    }
}

/// The epoch rule of `InstallRelease` and `ActivateGeneration`: the persisted epoch must equal the request's, else
/// `DEP_MODE_EPOCH_STALE` (SEAM-19 §3.15 "activation re-checks the epoch"). An unreadable epoch is the source's own
/// refusal: the journal fails closed.
fn epoch_current(req: &HelperRequest, journal: &mut dyn JournalSource) -> Result<(), Refusal> {
    // SEAM-19 INV-DEP-13: a stale-mode request is refused before anything is written
    let persisted = journal.persisted()?;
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
    journal: &mut dyn JournalSource,
    ports: &mut dyn InstallPorts,
) -> Result<String, Refusal> {
    let owners = Owners {
        root_uid: h.root_uid,
        root_gid: h.root_gid,
        agent_uid: agent.uid,
    };
    match &req.action {
        HelperAction::UnitControl { .. } => {
            authorize(h, agent, req, journal).and_then(|plan| execute(h, &plan, sys))
        }
        HelperAction::InstallRelease { artifact } => {
            epoch_current(req, journal)?;
            let mut done = install::install_release(&h.root, &owners, artifact, ports)?;
            if done.role_files {
                // SEAM-19 OD-DEP-06: (§3.5, step 7d) install.rs wrote the role's checked role files (storage's or
                // the lb's); systemd loads them with exactly one daemon-reload, and nothing is enabled or started
                ran(sys.run(Call::DaemonReload), Call::DaemonReload)?;
                done.detail.push_str("; systemd reloaded");
            }
            if done.role_sysusers.is_some() || done.role_tmpfiles {
                // install.rs checked both role fragments (steps 7b, 7c) before either is applied here
                let mut detail = done.detail;
                if let Some(account) = done.role_sysusers {
                    // SEAM-19 INV-DEP-01: the role account is applied here, at InstallRelease, from the installed and
                    // checked release file by its fixed path; never at boot, and never through a sysusers.d directory
                    let call = Call::RoleSysusers(*artifact);
                    ran(sys.run(call), call)?;
                    detail.push_str(&format!("; its role account {account} applied"));
                }
                if done.role_tmpfiles {
                    // SEAM-19 INV-DEP-01: the role directories likewise, after the accounts they name, by the
                    // installed file's fixed path only (never a tmpfiles.d directory the boot service reads)
                    let call = Call::RoleTmpfiles(*artifact);
                    ran(sys.run(call), call)?;
                    detail.push_str("; its role directories created");
                }
                return Ok(detail);
            }
            let Some(instance) = done.sysusers else {
                return Ok(done.detail);
            };
            // §3.4: the release's own account, from its installed and checked fragment, by a fixed program and path
            let call = Call::Sysusers(*artifact);
            ran(sys.run(call), call)?;
            // S4.28 R2b (XO q134): the instance's credential directory, owned by the account just applied (the first
            // point it certainly exists), from the compiled row only
            let Some(row) = INTERIM_PROVIDER_UNITS
                .iter()
                .find(|r| r.instance == instance && r.credential_dir.is_some())
            else {
                return Ok(format!("{}; its service account applied", done.detail));
            };
            // SEAM-19 INV-DEP-34: the account comes from the compiled table, never from the release or the request
            let (user, group) = interim_provider_service_account(instance).ok_or_else(|| {
                Refusal::refused(format!(
                    "{instance} has no service account in the compiled table"
                ))
            })?;
            let (passwd, groups) = account_files(&h.root, h.root_uid)?;
            let (uid, gid) =
                accounts::service_account(&passwd, &groups, user, group).map_err(|e| {
                    Refusal::refused(format!(
                        "service account {user}:{group} is not usable: {}",
                        e.rule
                    ))
                })?;
            let dir = install::credential_dir(&h.root, &owners, row, uid, gid)?;
            Ok(format!(
                "{}; its service account applied; {} is its account's 0700 directory",
                done.detail,
                dir.unwrap_or_default()
            ))
        }
        // Rule (SEAM-19 ruling of 20 Nov 2026, nv-stx3, (i), amendments A-B): bound to the removed plugin record the
        // helper reads itself; a later live installation of the release makes it a no-op
        HelperAction::WithdrawRelease { artifact } => epoch_current(req, journal)
            .and_then(|()| crate::withdraw::authorize(req, artifact, journal))
            .and_then(|decision| match decision {
                crate::withdraw::Decision::Withdraw => {
                    crate::withdraw::withdraw_release(&h.root, &owners, artifact)
                }
                crate::withdraw::Decision::Superseded => {
                    tracing::info!(svc = "agent", instance = "nv-stx-helper", origin = "core",
                        f.journal_seq = req.journal_seq, f.artifact = %artifact,
                        "drain-queue: the withdrawal is superseded by a later installation; nothing written");
                    Ok(format!(
                        "a live installation of {artifact} was journalled after journal_seq {}; nothing written",
                        req.journal_seq
                    ))
                }
            }),
        HelperAction::ActivateGeneration {
            target: ActivationTarget::Installation(instance),
            artifact,
            generation,
        } => epoch_current(req, journal).and_then(|()| {
            install::activate_generation(&h.root, &owners, *instance, artifact, *generation, ports)
        }),
        HelperAction::ActivateGeneration {
            target: ActivationTarget::Role(role),
            artifact,
            generation,
        } => activatable_role(*role)
            .and_then(|_| epoch_current(req, journal))
            .and_then(|()| authorize_role_activation(req, *role, artifact, journal))
            .and_then(|(row, next, standing_g1)| {
                let detail = install::activate_role(
                    &h.root,
                    &owners,
                    row,
                    artifact,
                    *generation,
                    next,
                    standing_g1.as_ref(),
                    ports,
                )?;
                if row.kind != ArtifactKind::ThirdPartyRuntime {
                    return Ok(detail);
                }
                // TPR first install (XO ruling, 24 November 2026): the member unit is enabled only here, after its
                // generation is active (a re-run of an active generation enables it again, so a crash between the
                // generation write and this call is finished by the re-run); a refused activation returned above
                // and enabled nothing. The generation is committed by now, so a failed enable never refuses the request
                // (review M1, XO 24 November 2026): a refusal here would make the roll journal `failed` while the
                // helper sits one generation ahead, and every retry would meet DEP_GENERATION_CONFLICT for good. The
                // activation stands, the failure is logged, and the next activation of the role enables it again
                let call = Call::EnableRole(row);
                match ran(sys.run(call), call) {
                    Ok(()) => Ok(format!("{detail}; {} enabled", row.unit)),
                    Err(r) => {
                        tracing::error!(
                            svc = "agent",
                            instance = "nv-stx-helper",
                            origin = "core",
                            role = row.role,
                            f.unit = row.unit,
                            f.code = r.code,
                            f.detail = %r.detail,
                            "activate-generation: the generation is active but its unit was not enabled; it will not \
                             return after a reboot until the role's next activation enables it"
                        );
                        Ok(format!(
                            "{detail}; {} NOT enabled ({}): the generation is active, the role's next activation \
                             enables it",
                            row.unit, r.detail
                        ))
                    }
                }
            }),
        HelperAction::InstallUnit { unit, dropin } => epoch_current(req, journal)
            .and_then(|()| crate::preset_dropin::install_unit(h, unit, dropin, sys)),
        // S2.11 slices 2 and 3: its own fixed systemctl calls (show MainPID, start the writer), never a compiled row's
        HelperAction::DevDump { .. } | HelperAction::DevProfile { .. } => crate::dev_dump::serve(
            h,
            agent.gid,
            req,
            journal,
            &mut crate::dev_dump::SystemDumpPorts,
        ),
        // CP-001 / S4.23 T2 (b) P1: bound to the host-journal type 0x0045 record the helper reads itself
        HelperAction::InstallWebhookFile { .. } => epoch_current(req, journal)
            .and_then(|()| crate::webhook_install::install_webhook_file(h, agent, req, journal)),
    }
}

/// One run (module doc).
pub(crate) fn drain_queue(
    h: &Host,
    sys: &mut dyn Systemctl,
    journal: &mut dyn JournalSource,
) -> Result<Done, Refusal> {
    drain_queue_with(h, sys, journal, &mut NoFailpoints)
}

/// One run, with the writer's ports (tests inject failpoints; production uses [`NoFailpoints`]).
pub(crate) fn drain_queue_with(
    h: &Host,
    sys: &mut dyn Systemctl,
    journal: &mut dyn JournalSource,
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
    let outcome = act(h, &agent, &req, sys, journal, ports);
    let result = match &outcome {
        Ok(detail) => HelperResult {
            request_id: req.request_id,
            outcome: Outcome::Executed,
            code: None,
            detail: detail.clone(),
            transient: false,
        },
        // the exit status's split (70 transient, 78 refused) reaches the agent too: a settled refusal of a provider
        // Start fails its installation, a transient one is asked again (fsp01 21 November 2026)
        Err(r) => HelperResult {
            request_id: req.request_id,
            outcome: Outcome::Refused,
            code: Some(r.code.to_owned()),
            detail: r.detail.clone(),
            transient: r.transient,
        },
    };
    queue::write_result_bytes(&helper, h.root_uid, &agent, &id, &result.to_json())?;
    queue::record_done(&helper, h.root_uid, &agent, &id, &result)?;
    outcome.map(|_| Done::Executed)
}

/// The production run: report and map to the exit status.
pub(crate) fn run_system() -> u8 {
    let result = Host::system()
        .and_then(|h| drain_queue(&h, &mut SystemSystemctl, &mut JournalReader::new(&h)));
    report(&result)
}

/// Logs a run's outcome (one event) and maps it to the exit status.
pub(crate) fn report(result: &Result<Done, Refusal>) -> u8 {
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

/// #1808's suite for an instance with no `0x8032` record ever (the interim node.toml rule), kept whole by the merge.
#[cfg(test)]
#[path = "unit_control_unrecorded_tests.rs"]
mod unrecorded_tests;

/// The role-unit `UnitControl` and its per-launch instance token (KMS launch token, slice (a); CT-DEP-54).
#[cfg(test)]
#[path = "unit_control_role_tests.rs"]
mod role_tests;

/// (S5.8 slice 9) The HAProxy frontend unit's `UnitControl`: `Reload` only.
#[cfg(test)]
#[path = "unit_control_frontend_tests.rs"]
mod frontend_tests;
