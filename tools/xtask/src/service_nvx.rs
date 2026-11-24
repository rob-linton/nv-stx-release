//! `cargo xtask package-service --nvx --role <role>`: the unsigned role-service `.nvx` of one `cargo xtask dist`
//! output and its signing request (S5.3, WP-D4-03 task 1; SEAM-19 §3.2, §3.5, §3.14).
//!
//! - **Input.** One `cargo xtask dist -p <package>` output directory (`--dist DIR`): the binary,
//!   `build-record.v1.json` and `sbom.cdx.json`. Nothing is compiled here, so `nv-stx-build::pipeline` stays the one
//!   build path (SEAM-01 INV-WS-56). The record must be a clean, non-development `card` release build of exactly the
//!   role's binary, binding the binary and SBOM by SHA-256 (`provider_nvx::check_release_dist`, shared with
//!   `package-provider`).
//! - **The role.** [`ROLES`] names each role this command packages, with its `artifact_kind`, `execution_class` and
//!   the shipped unit, read byte for byte from `packaging/` (the verifier's since S5.4 P2). The
//!   kms, storage and (S4.22) lb rows match `nv-stx-helper`'s `ROLE_UNITS` (kind, class, entrypoint and unit name), so
//!   the release the helper's InstallRelease takes is one its role activation accepts; verifier and console follow
//!   SEAM-19 §3.2's process table and have no helper row yet.
//! - **The manifest.** SEAM-19's core from the record and the caller's flags, the configless descriptor of
//!   `package-core`, no `extension` (not a plugin or provider), empty `privileges`, and `units` naming the packed
//!   unit file by path and SHA-256 (SEAM-19 §3.14 `units`; the verifier binds it, the helper's activation requires it).
//!   (S4.23 T2 P3) storage's release also lists its worker-unit plumbing under [`ROLE_FILES_DIR`] and its launcher and
//!   worker control helper as `tool` entrypoints, each from the same build as the role binary.
//! - **The output.** The `.nvx` and `signing-request.json` through `core_nvx::write_unsigned`, so
//!   `tools/signing/nvx-sign.py` signs it unchanged. Nothing here signs (SEAM-19 §3.15; D10).

use crate::core_nvx::{Identities, NvxOpts, PackFile};
use crate::package_core::{DistOutput, read_dist};
use crate::provider_nvx::{check_release_dist, file_name};
use crate::util::{Findings, sha256_hex};
use anyhow::{Context, Result, bail};
use nv_stx_package::ArtifactManifest;
use nv_stx_package::manifest::FileMode;
use serde_json::json;
use std::path::{Path, PathBuf};

/// One role service this command packages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Role {
    /// The role (`nv-stx-helper` `ROLE_UNITS[].role`).
    pub name: &'static str,
    /// The one (deployment profile, target triple) the role's release may be built for, when SEAM-19 pins its host:
    /// the console's x86_64 generic-host `mgmt-host` (§3.28.1, OD-DEP-16, D29 (4); `package-console`'s own pair).
    /// `None`: any card release the shared checks admit.
    pub host: Option<(&'static str, &'static str)>,
    /// The Cargo package, which is also its one binary and the release's entrypoint.
    pub package: &'static str,
    /// SEAM-19 `artifact_kind`.
    pub kind: &'static str,
    /// SEAM-19 `execution_class`.
    pub class: &'static str,
    /// The role unit (SEAM-19 §3.2) and its text, byte for byte the shipped `packaging/` file; `None` for a role whose
    /// unit `packaging/` does not ship yet (the release then lists no `units`, which SEAM-19 §3.14 requires only of
    /// data-service and third-party releases).
    pub unit: Option<(&'static str, &'static [u8])>,
    /// (S4.23 task 5; nv-stx2's SEAM-19 condition 12 of 19 November 2026) A second bin of the role's package that its
    /// release carries beside the entrypoint, from its own `xtask dist --bin` output of the same build: storage's
    /// trusted worker launcher, which the worker template execs from `roles/storage/active/bin/`. A release of a role
    /// that names one is refused without it.
    pub launcher: Option<&'static str>,
    /// (S4.23 T2 P3) A third bin of the role's package its release carries as a `tool` entrypoint, from its own
    /// `xtask dist --bin` output of the same build ([`check_worker_ctl`]): storage's worker-unit control helper, which
    /// `nv-stx-worker-ctl-storage@.service` execs from `roles/storage/active/bin/`. A release of a role that names one
    /// is refused without it.
    pub worker_ctl: Option<&'static str>,
    /// (S4.23 T2 P3) The role's closed list of base-system files ([`RoleFile`]), each byte for byte its `packaging/`
    /// file, packed under [`ROLE_FILES_DIR`]: `nv-stx-helper`'s InstallRelease holds each to its own compiled row and
    /// writes its own bytes to the row's destination. Empty for every role but storage and (S5.8) the lb.
    pub role_files: &'static [RoleFile],
    /// The role's `sysusers.d` fragment, byte for byte the shipped `packaging/<role>/sysusers.d/` file, packed as
    /// `core_layout::RELEASE_ROLE_SYSUSERS` 0444: the role account `nv-stx-helper`'s InstallRelease checks against its
    /// compiled `ROLE_ACCOUNTS` row and applies (the XO's q134, EX-D0-08). Only a data-service role with a row carries
    /// one; `None` for every other.
    pub sysusers: Option<&'static [u8]>,
    /// The role's `tmpfiles.d` fragment, byte for byte the shipped `packaging/<role>/tmpfiles.d/` file, packed as
    /// `core_layout::RELEASE_ROLE_TMPFILES` 0444: the role directories `nv-stx-helper` checks against its compiled
    /// `ROLE_TMPFILES` row and creates at InstallRelease and before each start of the role (EX-D0-08 PR 2; nv-stx3's
    /// ruling Q5). Only a data-service role with a row carries one; `None` for every other.
    pub tmpfiles: Option<&'static [u8]>,
}

/// (S4.23 T2 P3) One base-system file a role release carries: its path in the release (below [`ROLE_FILES_DIR`]), its
/// bytes (the shipped `packaging/` file, read at compile time) and its release mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoleFile {
    /// The path in the release. SEAM-19 §3.14's path rule admits no `@`, so a template unit's `@` is `+` here; the
    /// helper's compiled row maps the path to the destination.
    pub path: &'static str,
    /// The file, byte for byte the `packaging/` file.
    pub bytes: &'static [u8],
    /// 0444 for a unit or the polkit rule, 0555 for the userdb generator.
    pub mode: FileMode,
}

/// (S4.23 T2 P3) Where a role's [`RoleFile`]s sit in the release: the one prefix `nv-stx-helper`'s InstallRelease reads
/// them from (its `role_files::RELEASE_ROLE_FILES`, spelled out here since xtask does not link the agent).
pub const ROLE_FILES_DIR: &str = "role-files";

/// (S4.23 T2 P3; MINOR-LOG 2026-11-21 "the product install path ships no worker-unit plumbing") storage's worker-unit
/// plumbing and its role unit, which beds installed by hand: the role unit, the worker slots' userdb unit, the worker
/// control socket and its per-connection service, the worker template, the polkit rule and the slots' userdb
/// generator. `nv-stx-helper`'s `role_files::STORAGE_ROLE_FILES` holds the same seven files.
pub const STORAGE_ROLE_FILES: [RoleFile; 7] = [
    RoleFile {
        path: "role-files/nv-stx-storage.service",
        bytes: include_bytes!("../../../packaging/storage/systemd/nv-stx-storage.service"),
        mode: FileMode::ReadOnly,
    },
    RoleFile {
        path: "role-files/nv-stx-worker-slots.service",
        bytes: include_bytes!("../../../packaging/storage/systemd/nv-stx-worker-slots.service"),
        mode: FileMode::ReadOnly,
    },
    RoleFile {
        path: "role-files/nv-stx-worker-ctl-storage.socket",
        bytes: include_bytes!(
            "../../../packaging/storage/systemd/nv-stx-worker-ctl-storage.socket"
        ),
        mode: FileMode::ReadOnly,
    },
    RoleFile {
        path: "role-files/nv-stx-worker-ctl-storage+.service",
        bytes: include_bytes!(
            "../../../packaging/storage/systemd/nv-stx-worker-ctl-storage@.service"
        ),
        mode: FileMode::ReadOnly,
    },
    RoleFile {
        path: "role-files/nvstx-worker+.service",
        bytes: include_bytes!("../../../packaging/storage/systemd/nvstx-worker@.service"),
        mode: FileMode::ReadOnly,
    },
    RoleFile {
        path: "role-files/50-nv-stx-worker.rules",
        bytes: include_bytes!("../../../packaging/storage/polkit-1/rules.d/50-nv-stx-worker.rules"),
        mode: FileMode::ReadOnly,
    },
    RoleFile {
        path: "role-files/nv-stx-worker-slots-userdb",
        bytes: include_bytes!("../../../packaging/storage/libexec/nv-stx-worker-slots-userdb"),
        mode: FileMode::Executable,
    },
];

/// (S5.8; the XO's G1: no product path installed `nv-stx-lb.service`) the lb's twins of [`STORAGE_ROLE_FILES`]
/// (`packaging/README.md` `lb/`): the role unit, the lb slots' userdb unit, the lb worker control socket and its
/// per-connection service, the lb worker template, the polkit rule and the one userdb generator source, plus the lb
/// workers' nested slice, which for storage the core package ships and for the lb only its release.
/// `nv-stx-helper`'s `role_files::LB_ROLE_FILES` holds the same eight files.
pub const LB_ROLE_FILES: [RoleFile; 8] = [
    RoleFile {
        path: "role-files/nv-stx-lb.service",
        bytes: include_bytes!("../../../packaging/lb/systemd/nv-stx-lb.service"),
        mode: FileMode::ReadOnly,
    },
    RoleFile {
        path: "role-files/nv-stx-lbworker-slots.service",
        bytes: include_bytes!("../../../packaging/lb/systemd/nv-stx-lbworker-slots.service"),
        mode: FileMode::ReadOnly,
    },
    RoleFile {
        path: "role-files/nv-stx-worker-ctl-lb.socket",
        bytes: include_bytes!("../../../packaging/lb/systemd/nv-stx-worker-ctl-lb.socket"),
        mode: FileMode::ReadOnly,
    },
    RoleFile {
        path: "role-files/nv-stx-worker-ctl-lb+.service",
        bytes: include_bytes!("../../../packaging/lb/systemd/nv-stx-worker-ctl-lb@.service"),
        mode: FileMode::ReadOnly,
    },
    RoleFile {
        path: "role-files/nvstx-lbworker+.service",
        bytes: include_bytes!("../../../packaging/lb/systemd/nvstx-lbworker@.service"),
        mode: FileMode::ReadOnly,
    },
    RoleFile {
        path: "role-files/nvstx-data-workers-lb.slice",
        bytes: include_bytes!("../../../packaging/lb/systemd/nvstx-data-workers-lb.slice"),
        mode: FileMode::ReadOnly,
    },
    RoleFile {
        path: "role-files/51-nv-stx-lbworker.rules",
        bytes: include_bytes!("../../../packaging/lb/polkit-1/rules.d/51-nv-stx-lbworker.rules"),
        mode: FileMode::ReadOnly,
    },
    RoleFile {
        path: "role-files/nv-stx-worker-slots-userdb",
        bytes: include_bytes!("../../../packaging/storage/libexec/nv-stx-worker-slots-userdb"),
        mode: FileMode::Executable,
    },
];

/// The roles `package-service` packages (SEAM-19 §3.2's process table: kind, class, entrypoint and unit). kms is the
/// role `nv-stx-helper` installs (InstallRelease takes kms-service, the SEAM-19 co-owners' ruling 3, 13 November 2026)
/// and activates (`Activation::Required`); its row, storage's and the lb's match the helper's `ROLE_UNITS`. storage
/// (S5.3 T1; activated since the XO's q134) and lb (activated since S4.22), both data-service releases installed by
/// InstallRelease and activated through the data-service service upgrade, which tells them apart by the unit their
/// manifest lists; verifier and console are packaged and signed so a production policy can admit their releases, and
/// have no helper row, so each of their signed releases is admission evidence, not an install. (S4.23 T2 P3) storage's
/// release also carries its worker-unit plumbing ([`STORAGE_ROLE_FILES`]: the role unit, the worker slots' userdb unit,
/// the worker control socket and service, the worker template, the polkit rule and the userdb generator, under
/// [`ROLE_FILES_DIR`]) and its worker control helper `bin/nv-stx-worker-ctl` ([`Role::worker_ctl`]), which the helper's
/// InstallRelease installs; the lb is a data-service release whose release (S5.8) likewise carries its role unit and
/// worker-unit plumbing ([`LB_ROLE_FILES`]; its launcher and worker control bins are a later row), verifier and
/// console management-service releases (SEAM-19 §3.14 OD-DEP-09). (S5.4 P2) The verifier's release
/// carries `nv-stx-verifier.service` (SEAM-19 §3.2), shipped in `packaging/verifier/`.
pub const ROLES: [Role; 5] = [
    Role {
        name: "kms",
        host: None,
        package: "nv-stx-kms",
        kind: "kms-service",
        class: "kms-service",
        unit: Some((
            "nv-stx-kms.service",
            include_bytes!("../../../packaging/kms/systemd/nv-stx-kms.service"),
        )),
        launcher: None,
        worker_ctl: None,
        role_files: &[],
        sysusers: None,
        tmpfiles: None,
    },
    Role {
        name: "storage",
        host: None,
        package: "nv-stx-storage",
        kind: "data-service",
        class: "data-service",
        unit: Some((
            "nv-stx-storage.service",
            include_bytes!("../../../packaging/storage/systemd/nv-stx-storage.service"),
        )),
        launcher: Some("nv-stx-worker-launch"),
        worker_ctl: Some("nv-stx-worker-ctl"),
        role_files: &STORAGE_ROLE_FILES,
        sysusers: Some(include_bytes!(
            "../../../packaging/storage/sysusers.d/nv-stx-storage.conf"
        )),
        tmpfiles: Some(include_bytes!(
            "../../../packaging/storage/tmpfiles.d/nv-stx-storage.conf"
        )),
    },
    Role {
        name: "lb",
        host: None,
        package: "nv-stx-lb",
        kind: "data-service",
        class: "data-service",
        unit: Some((
            "nv-stx-lb.service",
            include_bytes!("../../../packaging/lb/systemd/nv-stx-lb.service"),
        )),
        launcher: None,
        worker_ctl: None,
        // SEAM-19 OD-DEP-06: (§3.5) the lb's role unit and worker-unit plumbing, which the helper installs
        role_files: &LB_ROLE_FILES,
        sysusers: Some(include_bytes!(
            "../../../packaging/lb/sysusers.d/nv-stx-lb.conf"
        )),
        tmpfiles: Some(include_bytes!(
            "../../../packaging/lb/tmpfiles.d/nv-stx-lb.conf"
        )),
    },
    Role {
        name: "verifier",
        host: None,
        package: "nv-stx-verifier",
        kind: "management-service",
        class: "management-service",
        unit: Some((
            "nv-stx-verifier.service",
            include_bytes!("../../../packaging/verifier/systemd/nv-stx-verifier.service"),
        )),
        launcher: None,
        worker_ctl: None,
        role_files: &[],
        sysusers: None,
        tmpfiles: None,
    },
    Role {
        name: "console",
        host: Some((
            crate::package_console::DEPLOYMENT_PROFILE,
            crate::package_console::TARGET,
        )),
        package: "nv-stx-console",
        kind: "management-service",
        class: "management-service",
        unit: Some((
            "nv-stx-console.service",
            include_bytes!("../../../packaging/console/systemd/nv-stx-console.service"),
        )),
        launcher: None,
        worker_ctl: None,
        role_files: &[],
        sysusers: None,
        tmpfiles: None,
    },
];

/// Where the unit file sits in the release (the path `nv-stx-helper`'s role tests lay out).
pub const UNIT_DIR: &str = "units";
/// Where a role's `sysusers.d` fragment ([`Role::sysusers`]) sits in the release: `nv_stx_config::core_layout::
/// RELEASE_ROLE_SYSUSERS`, the one path `nv-stx-helper`'s InstallRelease reads it from (spelled out here, as the
/// helper's tests spell it out, since xtask does not link `nv-stx-config`).
pub const ROLE_SYSUSERS_PATH: &str = "share/sysusers.d/nv-stx-role.conf";
/// Where a role's `tmpfiles.d` fragment ([`Role::tmpfiles`]) sits in the release: `nv_stx_config::core_layout::
/// RELEASE_ROLE_TMPFILES`, spelled out for the same reason.
pub const ROLE_TMPFILES_PATH: &str = "share/tmpfiles.d/nv-stx-role.conf";
/// The configless descriptor, as `package-core` packs it.
pub const CONFIG_PATH: &str = "share/config.schema.json";
/// The configless descriptor's bytes (also `package-profile`'s).
pub const CONFIGLESS_SCHEMA: &[u8] = br#"{"additionalProperties":false,"type":"object"}"#;

/// The row of `name`, if [`ROLES`] has one.
pub fn role(name: &str) -> Option<&'static Role> {
    ROLES.iter().find(|r| r.name == name)
}

/// The named error of a dist output whose recorded features include a bed-only or development feature.
pub const BED_FEATURE_REFUSED: &str = "PACKAGE_SERVICE_BED_FEATURE_REFUSED";

/// Bed-only and development features a release-signed role service never carries, by name: the KMS's unsigned
/// admission-signers decoder (SEAM-13 INV-ID-56), the development gate, the bed config source, the failpoint
/// feature and the lb's DEVELOPMENT-ONLY cuObject direct-client provider (RDMA R2, not M0-qualified, SEAM-07
/// OD-S3-24/29; #2814 review L2), and storage's `backup-loopback` (S4.18 F1, nv-stx's ruling of 21 November 2026: the
/// development-loopback backup destination and the backup read mint, refused as `dev-gate` is). [`bed_only_feature`]
/// also refuses any other `dev-*` or `bed-*` feature, so a new bed feature is refused before anyone lists it here.
pub const BED_ONLY_FEATURES: [&str; 6] = [
    "dev-admission-signers",
    "dev-gate",
    "backup-loopback",
    "bed-config-source",
    "dev-failpoints",
    "provider-cuobject-rdma",
];

/// The named error of a dist binary that holds [`BED_SLOT_LAUNCH_MARKER`].
pub const BED_LAUNCHER_REFUSED: &str = "PACKAGE_SERVICE_BED_LAUNCHER_REFUSED";

/// (s39cp8) The bytes storage's bed slot launcher logs on every launch (`exec::resolver::bed::BED_SLOT_LAUNCH_MARKER`,
/// compiled only under `dev-failpoints` and `dev-worker`), spelled out here as `ROLE_SYSUSERS_PATH` is, since xtask does
/// not link storage; the tests pin the two byte for byte. A role binary holding them can reach the bed launcher, so
/// [`check_dist`] refuses it whatever its build record says: the artifact's own bytes are the oracle.
pub const BED_SLOT_LAUNCH_MARKER: &str = "BED_SLOT_LAUNCH_MARKER 6f1c2b7e-93d4-4a58-b0e2-5c8a71d94f36: local launch, not isolation evidence";

/// Whether `binary` holds [`BED_SLOT_LAUNCH_MARKER`].
pub fn holds_bed_launcher(binary: &[u8]) -> bool {
    let m = BED_SLOT_LAUNCH_MARKER.as_bytes();
    binary.windows(m.len()).any(|w| w == m)
}

/// Whether `feature` is one a release-signed role service never carries ([`BED_ONLY_FEATURES`], or a `dev-*` or
/// `bed-*` name).
pub fn bed_only_feature(feature: &str) -> bool {
    BED_ONLY_FEATURES.contains(&feature)
        || feature.starts_with("dev-")
        || feature.starts_with("bed-")
}

/// Every reason `d` cannot become `r`'s release (empty when it can).
pub fn check_dist(d: &DistOutput, r: &Role, want_profile: Option<&str>) -> Findings {
    let mut f = check_release_dist(
        d,
        r.package,
        r.package,
        want_profile,
        &format!("a {} release", r.kind),
    );
    // SEAM-19 INV-DEP-11: a production-signed release never carries a bed-only or development feature, whatever
    // `development_only` says (the XO ruling of 15 November 2026 on #2577: a KMS with dev-admission-signers would ship
    // development admission signers)
    for feat in d.record.features.iter().filter(|x| bed_only_feature(x)) {
        f.err(format!(
            "{BED_FEATURE_REFUSED}: {}: feature {feat} is bed-only or development and is never packaged for release signing",
            r.package
        ));
    }
    // SEAM-19 INV-DEP-11: every role binary is scanned (s39cp8), whatever its record names, so a release build that
    // could reach the bed slot launcher is refused by its own bytes
    if holds_bed_launcher(&d.binary) {
        f.err(format!(
            "{BED_LAUNCHER_REFUSED}: {}: the binary holds the bed slot launcher's marker and is never packaged for release signing",
            r.package
        ));
    }
    // SEAM-19 INV-DEP-58 OD-DEP-16: a role pinned to one host (the console's x86_64 generic-host mgmt-host, §3.28.1,
    // D29 (4)) is never released for another, as `package-console` refuses (pilot review H1)
    if let Some((profile, target)) = r.host {
        let got = d.record.deployment_profile.as_deref();
        if got != Some(profile) || d.record.target != target {
            f.err(format!(
                "{}: a {} release is built for {profile} {target} only, not {} {}",
                r.package,
                r.name,
                got.unwrap_or("bluefield (absent)"),
                d.record.target
            ));
        }
    }
    f
}

/// (S4.23 task 5) Every reason `l` cannot be the launcher `r`'s release of `d` carries (empty when it can): a clean
/// card release build of exactly `r`'s launcher bin of `r`'s package, from the same build as `d` (source revision and
/// tree, lockfile, target, deployment profile and features all equal), so the launcher the worker template execs is
/// never from another tree or feature set than the storage it serves. A role with no launcher takes none.
pub fn check_launcher(d: &DistOutput, l: Option<&DistOutput>, r: &Role) -> Findings {
    let mut f = Findings::default();
    match (r.launcher, l) {
        (None, None) => {}
        (None, Some(_)) => f.err(format!(
            "{}: a {} release carries no launcher; --launcher-dist is for storage only",
            r.package, r.name
        )),
        (Some(bin), None) => f.err(format!(
            "{bin}: a {} release carries its trusted worker launcher (the worker template execs it); pass \
             --launcher-dist with the `xtask dist -p {} --bin {bin}` output of the same build",
            r.name, r.package
        )),
        (Some(bin), Some(l)) => f.extend(same_build_bin(d, l, r, bin, "launcher")),
    }
    f
}

/// (S4.23 T2 P3) Every reason `w` cannot be the worker control helper `r`'s release of `d` carries (empty when it
/// can): [`check_launcher`]'s same-build rule for [`Role::worker_ctl`], so the helper the worker control unit execs as
/// root is never from another tree or feature set than the storage it serves. A role with none takes none.
pub fn check_worker_ctl(d: &DistOutput, w: Option<&DistOutput>, r: &Role) -> Findings {
    let mut f = Findings::default();
    match (r.worker_ctl, w) {
        (None, None) => {}
        (None, Some(_)) => f.err(format!(
            "{}: a {} release carries no worker control helper; --worker-ctl-dist is for storage only",
            r.package, r.name
        )),
        (Some(bin), None) => f.err(format!(
            "{bin}: a {} release carries its worker control helper (nv-stx-worker-ctl-storage@.service execs it); \
             pass --worker-ctl-dist with the `xtask dist -p {} --bin {bin}` output of the same build",
            r.name, r.package
        )),
        (Some(bin), Some(w)) => f.extend(same_build_bin(d, w, r, bin, "worker control helper")),
    }
    f
}

/// The same-build rule of a second bin `bin` of `r`'s package (`l`, its dist output) beside the role binary `d`: a clean
/// card release build of exactly that bin, whose source revision and tree, lockfile, target, deployment profile and
/// features all equal `d`'s.
fn same_build_bin(d: &DistOutput, l: &DistOutput, r: &Role, bin: &str, what: &str) -> Findings {
    let mut f = check_release_dist(
        l,
        r.package,
        bin,
        None,
        &format!("a {} release's {what}", r.kind),
    );
    let (a, b) = (&d.record, &l.record);
    let same = [
        ("source revision", a.source.revision == b.source.revision),
        ("source tree", a.source.tree_sha256 == b.source.tree_sha256),
        ("lockfile", a.lockfile_sha256 == b.lockfile_sha256),
        ("target", a.target == b.target),
        (
            "deployment profile",
            a.deployment_profile == b.deployment_profile,
        ),
        ("features", a.features == b.features),
    ];
    for (field, ok) in same {
        if !ok {
            f.err(format!(
                "{bin}: its {field} is not {}'s: the {what} comes from the same build as the role binary",
                r.package
            ));
        }
    }
    f
}

/// The manifest template and the files, in `.nvx` order. `launcher` is the role's launcher dist ([`check_launcher`])
/// and `worker_ctl` its worker control helper's ([`check_worker_ctl`]), each packed as a `tool` entrypoint under `bin/`
/// with its own build record and SBOM.
pub fn assemble(
    role: &Role,
    d: &DistOutput,
    launcher: Option<&DistOutput>,
    worker_ctl: Option<&DistOutput>,
    ids: &Identities,
    o: &NvxOpts,
) -> Result<(ArtifactManifest, Vec<PackFile>)> {
    let r = &d.record;
    let bin = role.package;
    let short_rev = r
        .source
        .revision
        .get(..12)
        .context("source.revision shorter than 12")?;
    let entry_path = format!("bin/{bin}");
    let unit = role
        .unit
        .map(|(name, text)| (name, format!("{UNIT_DIR}/{name}"), text));
    let record_path = format!("share/build-record.{bin}.json");
    let sbom_path = format!("share/sbom.{bin}.cdx.json");
    let features: Vec<&str> = r
        .cpu_baseline
        .split(',')
        .filter(|s| !s.is_empty())
        .collect();
    // (S4.23 task 5) the launcher beside the entrypoint, under `bin/` with its own record and SBOM; (S4.23 T2 P3) then
    // the worker control helper likewise
    let tools: Vec<_> = [role.launcher.zip(launcher), role.worker_ctl.zip(worker_ctl)]
        .into_iter()
        .flatten()
        .map(|(name, l)| {
            (
                name,
                format!("bin/{name}"),
                format!("share/build-record.{name}.json"),
                format!("share/sbom.{name}.cdx.json"),
                l,
            )
        })
        .collect();
    let mut entrypoints = vec![json!({"name": bin, "path": entry_path, "kind": "service"})];
    let mut records = vec![json!({"entrypoint": bin, "path": record_path})];
    for (name, path, record, _, _) in &tools {
        entrypoints.push(json!({"name": name, "path": path, "kind": "tool"}));
        records.push(json!({"entrypoint": name, "path": record}));
    }
    let mut target = json!({
        "triple": r.target,
        "cpu_features": features,
        "glibc_max": r.binary.glibc_max.strip_prefix("GLIBC_").unwrap_or(&r.binary.glibc_max),
        "kernel_min": o.kernel_min,
        "os": [], "bsp": [], "cards": []
    });
    if let Some(p) = &r.deployment_profile {
        target["deployment_profile"] = json!(p);
    }
    let manifest = json!({
        "schema": "nv-stx.artifact.v1",
        "artifact_kind": role.kind,
        "name": bin,
        "version": r.version,
        "release_id": format!("{bin}-{}-{short_rev}", r.version),
        "publisher": {"id": ids.publisher_id, "display": "nv-stx pre-release"},
        "execution_class": role.class,
        "target": target,
        "abi": {},
        "entrypoints": entrypoints,
        // the role unit (SEAM-19 §3.14 `units`), bound by digest; the helper activates only a release listing it
        "units": unit.iter().map(|(name, path, text)| json!({"unit": name, "path": path, "sha256": sha256_hex(text)}))
            .collect::<Vec<_>>(),
        "files": [],
        "dependencies": [],
        "privileges": {},
        "resources": {
            "memory_bytes": o.memory_bytes, "memlock_bytes": 0, "cpu_milli": o.cpu_milli,
            "hugepages_2m": 0, "disk_bytes": 0
        },
        "config": {"descriptor_path": CONFIG_PATH, "schema_sha256": sha256_hex(CONFIGLESS_SCHEMA)},
        "build": {
            "source_revision": r.source.revision,
            "source_tree_sha256": r.source.tree_sha256,
            "lockfile_sha256": r.lockfile_sha256,
            "toolchain_rustc": r.toolchain.rustc,
            "records": records
        },
        "sbom": {"path": sbom_path, "format": "cyclonedx-json"},
        "license": {"spdx": o.license_spdx, "redistribution": false},
        // SEAM-19 INV-DEP-11: a clean release build (check_dist) under a production policy
        "development_only": false,
        "security_version": o.security_version,
        "total_size_bytes": 0
    });
    let m: ArtifactManifest = serde_json::from_value(manifest).context("service manifest")?;
    let mut files = vec![(entry_path, FileMode::Executable, d.binary.clone())];
    if let Some((_, path, text)) = unit {
        files.push((path, FileMode::ReadOnly, text.to_vec()));
    }
    // SEAM-19 INV-DEP-12: the role's account fragment, 0444, which the helper's InstallRelease checks line by line
    // against its compiled row before it applies it
    if let Some(text) = role.sysusers {
        files.push((
            ROLE_SYSUSERS_PATH.to_owned(),
            FileMode::ReadOnly,
            text.to_vec(),
        ));
    }
    // SEAM-19 INV-DEP-12: the role's directories fragment, 0444, likewise checked line by line before it is applied
    if let Some(text) = role.tmpfiles {
        files.push((
            ROLE_TMPFILES_PATH.to_owned(),
            FileMode::ReadOnly,
            text.to_vec(),
        ));
    }
    // SEAM-19 OD-DEP-06: (§3.5) the role's worker-unit plumbing, each file byte for byte its packaging/ file at its release
    // mode, which the helper's InstallRelease holds to its own compiled rows before it writes its own bytes
    for rf in role.role_files {
        files.push((rf.path.to_owned(), rf.mode, rf.bytes.to_vec()));
    }
    files.extend([
        (
            CONFIG_PATH.to_owned(),
            FileMode::ReadOnly,
            CONFIGLESS_SCHEMA.to_vec(),
        ),
        (record_path, FileMode::ReadOnly, d.record_bytes.clone()),
        (sbom_path, FileMode::ReadOnly, d.sbom.clone()),
    ]);
    for (_, path, record, sbom, l) in tools {
        files.extend([
            (path, FileMode::Executable, l.binary.clone()),
            (record, FileMode::ReadOnly, l.record_bytes.clone()),
            (sbom, FileMode::ReadOnly, l.sbom.clone()),
        ]);
    }
    Ok((m, files))
}

/// Command options.
#[derive(Clone, Debug)]
pub struct Opts {
    pub role: String,
    pub dist: PathBuf,
    pub out: PathBuf,
    pub deployment_profile: Option<String>,
    /// (S4.23 task 5) The `xtask dist --bin <launcher>` output of the role's launcher ([`Role::launcher`]).
    pub launcher_dist: Option<PathBuf>,
    /// (S4.23 T2 P3) The `xtask dist --bin <helper>` output of the role's worker control helper ([`Role::worker_ctl`]).
    pub worker_ctl_dist: Option<PathBuf>,
    /// (CP-012 PR 3a) The native-dependency `.nvx` the storage release pins (`--pin-native`): the CP-012 EC library
    /// nv-stx-agent renders into storage's configuration from this pin (the SEAM-19 owner's ruling P1, 23 November 2026).
    pub pin_native: Option<PathBuf>,
    pub nvx: NvxOpts,
}

/// The native-dependencies a storage release may pin (`--pin-native`): the CP-012 EC library.
pub const PINNABLE_NATIVE: [&str; 1] = ["cp-012-ec"];

/// Every reason `pin` cannot be the native-dependency `r`'s release built from `d` pins (empty when it can): the
/// storage role only, a native-dependency named in [`PINNABLE_NATIVE`], built for the same triple and profile.
pub fn check_pin(r: &Role, d: &DistOutput, pin: &crate::profile_nvx::Pin) -> Findings {
    let mut f = Findings::default();
    let m = &pin.manifest;
    let shown = pin.path.display();
    if r.name != "storage" {
        f.err(format!(
            "{shown}: a {} release pins no native-dependency; --pin-native is for storage only",
            r.name
        ));
    }
    if m.artifact_kind != nv_stx_package::manifest::ArtifactKind::NativeDependency
        || !PINNABLE_NATIVE.contains(&m.name.as_str())
    {
        f.err(format!(
            "{shown}: is a {} named {}, not a native-dependency storage may pin (one of {PINNABLE_NATIVE:?})",
            m.artifact_kind.as_str(),
            m.name
        ));
    }
    if m.target.triple != d.record.target {
        f.err(format!(
            "{shown}: built for {}, not the release's {}",
            m.target.triple, d.record.target
        ));
    }
    let profile = d
        .record
        .deployment_profile
        .as_deref()
        .unwrap_or("bluefield");
    if m.target.deployment_profile.unwrap_or_default().as_str() != profile {
        f.err(format!(
            "{shown}: deployment profile {}, not the release's {profile}",
            m.target.deployment_profile.unwrap_or_default().as_str()
        ));
    }
    f
}

/// `template` pinning `pin` by its artifact (manifest) digest: SEAM-19's `dependencies[]` entry `{name, artifact_kind,
/// artifact_digest}`, the identity the helper verifies at activation and nv-stx-agent resolves at launch (the ruling's
/// condition 3: the pin is the native-dependency's artifact digest, never its library's file digest).
pub fn pinning(
    template: ArtifactManifest,
    pin: &crate::profile_nvx::Pin,
) -> Result<ArtifactManifest> {
    let mut v = serde_json::to_value(&template).context("storage manifest")?;
    v["dependencies"] = json!([{"name": pin.manifest.name, "artifact_kind": "native-dependency",
                                "artifact_digest": pin.digest.to_string()}]);
    serde_json::from_value(v).context("storage manifest with its native-dependency pin")
}

/// Entry point of `package-service`.
pub fn run(root: &Path, o: &Opts) -> Result<bool> {
    // the stamp gate of `xtask dist` for the build it packages, as `package-provider` runs it
    match crate::seam_stamp::dist_gate(root) {
        Ok(None) => {}
        Ok(Some(note)) => println!("package-service: {note}"),
        Err(e) => {
            eprintln!("package-service: {e}");
            return Ok(false);
        }
    }
    let Some(r) = role(&o.role) else {
        bail!(
            "package-service: unknown role {:?} (one of {:?})",
            o.role,
            ROLES.map(|r| r.name)
        );
    };
    let d = read_dist(&o.dist, r.package)?;
    let launcher = match (r.launcher, &o.launcher_dist) {
        (Some(bin), Some(dir)) => Some(read_dist(dir, bin)?),
        _ => None,
    };
    let worker_ctl = match (r.worker_ctl, &o.worker_ctl_dist) {
        (Some(bin), Some(dir)) => Some(read_dist(dir, bin)?),
        _ => None,
    };
    let mut f = check_dist(&d, r, o.deployment_profile.as_deref());
    if o.launcher_dist.is_some() && r.launcher.is_none() {
        f.err(format!(
            "{}: a {} release carries no launcher; --launcher-dist is for storage only",
            r.package, r.name
        ));
    } else {
        f.extend(check_launcher(&d, launcher.as_ref(), r));
    }
    if o.worker_ctl_dist.is_some() && r.worker_ctl.is_none() {
        f.err(format!(
            "{}: a {} release carries no worker control helper; --worker-ctl-dist is for storage only",
            r.package, r.name
        ));
    } else {
        f.extend(check_worker_ctl(&d, worker_ctl.as_ref(), r));
    }
    let pin = match &o.pin_native {
        Some(p) => Some(crate::profile_nvx::read_pin(p)?),
        None => None,
    };
    if let Some(p) = &pin {
        f.extend(check_pin(r, &d, p));
    }
    if !f.ok() {
        return Ok(f.report("package-service"));
    }
    let ids = crate::core_nvx::load_identities(&o.nvx.trust_policy)?;
    let (mut template, files) =
        assemble(r, &d, launcher.as_ref(), worker_ctl.as_ref(), &ids, &o.nvx)?;
    if let Some(p) = &pin {
        template = pinning(template, p)?;
    }
    let name = file_name(&template)?;
    std::fs::create_dir_all(&o.out).with_context(|| format!("creating {}", o.out.display()))?;
    crate::core_nvx::write_unsigned(&o.out, &name, template, &files, &ids, "package-service")?;
    Ok(true)
}

#[cfg(test)]
mod tests;
