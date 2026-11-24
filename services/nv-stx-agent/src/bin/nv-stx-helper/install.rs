//! `drain-queue`'s `InstallRelease` and `ActivateGeneration` verbs (SEAM-19 §3.6, §3.17 steps 2-3; S1.7 PR-1, the
//! SEAM-19 owner's rulings Q1-Q3, Q5 and Q7 of 10 November 2026). After this module the helper is the only code path
//! that writes `releases/` and `installations/`; `release.rs` stays their one reader.
//!
//! **InstallRelease** `{artifact}` (no path in the request, Q1):
//! 1. the epoch (in `unit_control.rs`, before this module runs);
//! 2. `packages/staged/<artifact>.manifest.json`, opened beneath `/` with no symlink in any component, a regular
//!    `nvstx-agent` file with one link, then [`PinnedManifest::open`]: bytes that do not hash to `artifact` are
//!    `DEP_ARTIFACT_DIGEST_MISMATCH`. Only `provider`, `plugin` (Q7), `native-dependency` (the SEAM-19 joint ruling
//!    of the owner nv-stx and the co-owner nv-stx3, accepted by the XO on 12 November 2026), `kms-service` (the
//!    co-owners' ruling 3, 13 November 2026), `data-service` (storage admission, PR2; the XO's q134) and
//!    `third-party-runtime` (the TiKV and PD members, OQ-D0-17 (B) slice 2) are installed; `core` stays with the
//!    updater. Installing a kms-service, data-service or third-party-runtime release is inert: it starts and enables
//!    no unit and writes nothing under `roles/` (only the role activation below does). (TPR first install) A
//!    third-party-runtime release takes steps 7b-7d as a data-service release does: its account and directory
//!    fragments, held to the `ROLE_ACCOUNTS` and `ROLE_TMPFILES` rows of its member unit, and its member unit (its
//!    `units/<unit>`, held to the compiled `role_files` row) written to `/usr/local/lib/systemd/system/` then one
//!    `daemon-reload`, never enabled here;
//!
//!    2a. a `third-party-runtime` release ([`third_party_rules`]) names exactly one of `nv-stx-tikv.service` and
//!    `nv-stx-pd.service` in `units[]`, has that row's `bin/<entrypoint>` as its one entrypoint, and carries the
//!    interim upstream build record (OD-DEP-30 open; `nv_stx_package::upstream_build`), read from the staged tree and
//!    held to its listed SHA-256, whose `binary_sha256` must be the entrypoint's: a binary whose digest differs from
//!    the record is `DEP_ARTIFACT_DIGEST_MISMATCH`. Each is checked before anything is written;
//! 3. the destination: `releases/<hex>` for a provider, plugin, kms-service, data-service or third-party-runtime;
//!    `releases/native-deps/<name>/<release_id>` for a
//!    native-dependency, where `<name>` and `<release_id>` come only from the verified manifest and each must be one
//!    plain path component (non-empty, at most 128 bytes, no `/` or NUL, no leading `.`, so never `.`, `..` or a
//!    `.tmp-` name), and `native-deps/` and `native-deps/<name>/` are created root 0755 when absent and opened with no
//!    symlink. A native-dependency lists no entrypoint, no `0555` file and nothing under `bin/`; its files are written
//!    0644 (no execute bit). An existing destination is verified against the manifest (listed files only,
//!    root-owned, exact mode, size and SHA-256, directories 0755): a match is Executed, anything else is refused and
//!    never overwritten;
//! 4. a stale `.tmp-<leaf>` beside the destination is removed (descriptor walk, `unlinkat`, never following a link)
//!    and created again 0700;
//! 5. for each manifest file in order: a plain relative path; its directories created 0755 beneath the tmp tree; the
//!    staged file opened beneath the staged tree with no symlink in any component and `O_NONBLOCK`, a regular
//!    `nvstx-agent` file with one link and the manifest's size; one read pass that hashes while it copies into an
//!    `O_CREAT|O_EXCL|O_NOFOLLOW` 0600 file; the SHA-256 compared, `fsync`, then `fchown` to root and `fchmod` to the
//!    manifest's 0444 or 0555, or 0644 for a native-dependency (the staged mode, setuid included, is never copied);
//!    Then, for every kind but native-dependency (nv-stx3's SEAM-19 ruling B2, 15 November 2026), the pinned manifest
//!    bytes of step 2 are written as the tree's top-level `manifest.json` (`O_CREAT|O_EXCL|O_NOFOLLOW`, `fsync`, root
//!    0444), inside the tmp tree, so the release never appears without them. A manifest whose `files[]` lists
//!    `manifest.json` is refused `DEP_ARTIFACT_LAYOUT_INVALID` before anything is written (every kind). Step 3's check
//!    of an existing tree accepts a top-level `manifest.json` only with exactly those bytes, root 0444, one link; a tree
//!    installed before the rule, without one, still verifies and is kept as it is (it is never written after the
//!    release is visible);
//! 6. every directory `fsync`ed, the tmp root `fchmod`ed 0755, `renameat2(.tmp-<leaf>, <leaf>, RENAME_NOREPLACE)`,
//!    then the parent `fsync`ed. A `.tmp-` name is never 64 hex digits, so the reader never admits a partial tree;
//!    `native-deps` is not 64 hex digits either, so the reader never takes it for a release (it opens only the name
//!    an `active` link gives, and refuses any name that is not a digest).
//! 7. a release whose manifest lists `core_layout::RELEASE_SYSUSERS` (SEAM-19 §3.4: the release brings its own
//!    account) must be a provider release listing it 0444, whose entrypoints name exactly one instance of the compiled
//!    `INTERIM_PROVIDER_ENTRYPOINTS`, and that instance must have a §3.2 account (user = group) and a group ceiling in
//!    the compiled tables; this is checked from the manifest before step 3, so a refusal writes nothing. After step 6
//!    (or a verified existing tree) the installed fragment is read beneath the release, with no symlink, and held to
//!    `parse_release_sysusers` for that account and ceiling. A fragment refused there leaves the inert tree in place
//!    (a re-run refuses it the same way, and no account means no start). The caller (`unit_control.rs`) then runs
//!    `systemd-sysusers` on the installed file;
//!
//!    7b. (the XO's q134, EX-D0-08: a fresh node gets its role accounts with no operator step; nv-stx3's SEAM-19 ruling
//!    option (2)) a release whose manifest lists `core_layout::RELEASE_ROLE_SYSUSERS` must be a data-service release
//!    listing it 0444 whose `units[]` names exactly one unit of the compiled `ROLE_ACCOUNTS`, and that unit's
//!    `ROLE_UNITS` row must be a data-service role running as the row's account; checked from the manifest before
//!    step 3, so a refusal writes nothing. After step 6 (or a verified existing tree) the installed fragment is held to
//!    `parse_role_sysusers` for that row: the account, its memberships and the groups it may create, every line, so
//!    one bad line refuses the whole release and nothing is applied. The caller then runs `systemd-sysusers` on the
//!    installed file only, by its fixed path below `releases/` (never copied into a `sysusers.d` directory, so the boot
//!    `systemd-sysusers.service` never reads it). An account that exists is left as it is, so a re-run of the same
//!    InstallRelease changes nothing; nothing ever removes an account. Role eligibility stays at activation (ruling
//!    3): the account now exists, so the role's activation passes `role_eligible`. The role's base units are a later
//!    slice;
//!
//!    7c. (EX-D0-08 PR 2; nv-stx3's SEAM-19 rulings (b) and Q1-Q5 of 22 November 2026) likewise a release whose
//!    manifest lists `core_layout::RELEASE_ROLE_TMPFILES` must be a data-service release listing it 0444 whose
//!    `units[]` names exactly one unit of the compiled `ROLE_TMPFILES`, a data-service role running as the row's
//!    account; checked from the manifest before step 3. The fragment is keyed by the manifest (nv-stx3's exact-match
//!    ruling, 22 November 2026): a staged tree carrying it unlisted is refused before step 3, never ignored, and a
//!    listed one that is missing or whose bytes differ from the listed SHA-256 refuses (at step 5, and again below).
//!    After step 6 the installed fragment (a root-owned regular file no one else can write, read with no symlink) is
//!    held to its manifest entry's size and SHA-256 and to `parse_role_tmpfiles` for that row (every line exactly a
//!    line of the compiled row, every row line present) before anything is applied: steps 7b and 7c both check before
//!    the caller runs either program, so one bad line in either fragment applies nothing. The caller then runs `systemd-tmpfiles --create` on the installed file only, by its
//!    fixed path below `releases/` (never `--remove`, `--clean` or `--boot`, never a directory or a glob, never a
//!    `tmpfiles.d` directory, so the boot `systemd-tmpfiles-setup.service` never reads it), after `systemd-sysusers`
//!    of step 7b so the accounts it names exist. `unit_control.rs` re-checks and re-applies the active release's file
//!    before each start of the role unit, against the same entry of that release's pinned manifest
//!    ([`active_role_tmpfiles`]), since `/run` is empty after a reboot;
//!
//!    7d. (S4.23 T2 P3; SEAM-19 §3.5 OD-DEP-06; the XO's q134) a storage release (data-service, `units[]` exactly
//!    `nv-stx-storage.service`) that lists anything under `role-files/` must list exactly the compiled
//!    `role_files::STORAGE_ROLE_FILES` rows, each at its row's mode, size and SHA-256, and its staged tree may hold
//!    nothing else there; checked from the manifest and the staged tree before step 3, so a refusal writes nothing.
//!    After step 6 (and 7b, 7c) the installed copies are held to the compiled bytes, and only then the helper writes its
//!    own compiled bytes (never the release's) to each row's fixed destination: the role unit and worker units below
//!    `/usr/local/lib/systemd/system/` and the polkit rule below `/usr/share/polkit-1/rules.d/`, root 0444, the slots'
//!    userdb generator below `/usr/lib/nv-stx/storage/libexec/`, root 0755 (temporary file, `fsync`, `fchmod`,
//!    rename, directory `fsync`; missing parents root 0755). The caller then runs one `systemctl daemon-reload`;
//!    nothing is enabled or started. A storage release listing nothing there, and every other release, writes none of
//!    these destinations. (S5.8) An lb release (`units[]` exactly `nv-stx-lb.service`) likewise, against
//!    `role_files::LB_ROLE_FILES`: its role unit, worker units and nested slice root 0444, its polkit rule root 0444,
//!    and its copy of the generator below `/usr/lib/nv-stx/lb/libexec/` root 0755; a row of the other role's set is not
//!    its row and refuses the release;
//! 8. (S4.28 R2b, XO q134) then, for an instance whose compiled row has a `credential_dir`, the caller resolves the
//!    account it just applied from `/etc/passwd` and `/etc/group` and [`credential_dir`] makes the directory 0700
//!    owned by that account. This is the first point where the account certainly exists (it comes only with the
//!    release, §3.4), and a re-run of the same InstallRelease repairs the directory.
//! 9. (SEAM-19 ruling of 20 November 2026, amendment C) for a `plugin` release, once step 3 or step 6 has the tree
//!    verified, its withdrawal marker `releases-withdrawn/<hex>` is removed (`withdraw.rs`, `clear_marker`).
//!
//! **ActivateGeneration** `{target: {installation}, artifact, generation}` (Q2, Q3, Q5):
//! 1. the epoch; the instance is an entry of the closed `HOSTABLE_PROVIDERS` list (the parser's [`HostedInstance`]);
//! 2. the staged manifest as above, which must be kind `provider` with a provider execution class (an installation
//!    is a provider process; a plugin release is refused, SEAM-16 INV-EXT-01) and must list the instance's
//!    `bin/<entrypoint>` (the one table `INTERIM_PROVIDER_ENTRYPOINTS`, which the reader also uses) as a 0555
//!    entrypoint;
//! 3. `releases/<hex>` must pass InstallRelease's step 3;
//! 4. every `dependencies[]` entry of kind `native-dependency` (joint ruling of 12 November 2026; there is no
//!    ActivationTarget for a native-dependency): its staged manifest read through the same digest-bound path as step 2
//!    at the pin's `artifact_digest`, which must be kind `native-dependency` and carry the pin's `name`; then
//!    `releases/native-deps/<name>/<release_id>` must pass step 3 against it. A missing staged manifest or tree is
//!    `DEP_DEPENDENCY_MISSING`; a kind or name other than the pin's, or a tree that fails step 3, is
//!    `DEP_ARTIFACT_DIGEST_MISMATCH`; either refuses the whole activation before anything changes. When the dependent
//!    is a core kind on `generic-host` (derived from its own pinned manifest by `vendor_pins_apply`, never from the
//!    request; false for every provider), every file of the installed tree, opened beneath it with no symlink, is read
//!    by the verifier's own step-7 reader `files_vendor_linked`: a vendor-pinned base name, `DT_SONAME` or `DT_NEEDED`,
//!    or an unreadable ELF is `DEP_PRIVILEGE_EXCEEDED` (SEAM-19 owner ruling, XO-approved, 12 November 2026).
//!    Dependencies of any other kind are not bound here;
//! 5. `installations/<instance>/` created 0755 when absent, and opened with no symlink; then each bind's current
//!    state is read, never followed: `installations/<instance>/native-deps/<name>` absent, or a root-owned symlink
//!    whose `readlinkat` text is exactly `../../../releases/native-deps/<name>/<release_id>` (left as it is) or the
//!    same form for another plain `<release_id>` of that name (replaced: a dependency upgrade). Anything else (a file,
//!    a directory, an absolute target, an extra `..`, another name, a planted `<name>.tmp` directory, or a
//!    `native-deps` that is not a directory reached with no symlink) is refused before anything changes;
//! 6. `generation` (u64 text, root 0444; absent = 0) must equal the request's `generation`, else
//!    `DEP_GENERATION_CONFLICT` and nothing changes. A state already at (`generation + 1`, `<hex>`) is Executed, after
//!    step 7 restores a bind that is missing or older. A link with no generation file is refused, except the one state
//!    a crashed first activation leaves: the link already at `<hex>` and an expected generation of 0, which the re-run
//!    finishes (Q3 "a re-run after a crash is idempotent on the identical release"). A generation file with no link is
//!    refused;
//! 7. the binds, before the `active` switch: `installations/<instance>/native-deps/` created root 0755 when absent;
//!    for each bind not already in place, `<name>.tmp` unlinked (never followed), `symlinkat` of the relative target,
//!    `renameat` over `<name>`, then the directory `fsync`ed. Links of dependencies no longer pinned are left alone;
//! 8. `active.tmp` unlinked (never followed), `symlinkat("../../releases/<hex>", active.tmp)`, renamed over `active`,
//!    the directory `fsync`ed;
//! 9. then `generation` written `n + 1` through `write_atomic` (0444). Link first, generation second: a crash between
//!    leaves the link at `n + 1` and the generation at `n`, and a re-run with the expected `n` finishes the job.
//!
//! **ActivateGeneration of a role** `{target: {role: "kms"}, artifact, generation}` (the SEAM-19 co-owners' Q2 lift
//! and ruling 2 of 13 November 2026; KMS launch token slice (b0)). The caller (`unit_control.rs`) has checked the epoch
//! and found, at the request's `journal_seq`, the role's latest `RoleActivation` record, `activating` with this
//! `artifact` and a generation `g`; then [`activate_role`]:
//! 0. this node must be eligible for the role ([`role_eligible`]: the role unit's account is in `/etc/passwd`, an
//!    interim signal until slice (b2)'s `RoleDesiredState` reader; ruling 3: eligibility is checked here, never at
//!    install), else refused before anything changes;
//! 1. `g` must be greater than the request's expected `generation` `n`, else `DEP_GENERATION_CONFLICT` (a rollback);
//! 2. the staged manifest as for an installation, which must be the role row's kind (`kms-service`), list the row's
//!    unit (`nv-stx-kms.service`) in `units[]` (Q-b: the manifest is checked at activation, not at each start), list
//!    `bin/<entrypoint>` as a 0555 entrypoint, and pin no native-dependency (a role has no bind location);
//! 3. `releases/<hex>` must pass InstallRelease's step 3;
//! 4. `roles/` and `roles/<role>/` created root 0755 when absent and opened with no symlink; `generation` and
//!    `active` read as an installation's step 6 reads them: a state already at (`g`, `<hex>`) is Executed, a link with
//!    no generation file is refused except a crashed first activation's and an adopted link's (below), a generation
//!    file with no link is refused, and the current generation (absent = 0) must equal `n`, else
//!    `DEP_GENERATION_CONFLICT`. **The adopted link** (a row with `adopts_link`, storage and lb; storage admission PR2):
//!    a card whose storage link was written before storage was activated has that link, no `generation` file and,
//!    since the agent's adopt-on-start, a standing generation-1 `active` record of the release the link names. With
//!    `n` = 1 and the link naming exactly that record's release, the absent file reads as generation 1, so the
//!    card's first activation through the route moves it to `g` = 2. The link naming this request's release (the
//!    latest `activating` record's) reads the same way: that first activation was interrupted between the link's
//!    rename and the generation write, and the agent's next start re-asks this request to finish it
//!    (`mgmt::role_launch::interrupted_adoption`). Any other link, record or expected generation is refused as
//!    before, and kms never takes this rule. **The first-install data guard** (TPR first install): for a TiKV or PD
//!    member (`FIRST_INSTALL_DATA_DIRS`) at `n` = 0, its data directory (`/var/lib/nv-stx/tikv` or `/pd`, beneath the
//!    root descriptor with no symlink) must be absent or empty, else `DEP_HELPER_REFUSED` before anything changes; a
//!    later generation is never blocked by data. After a successful activation of such a member the caller
//!    (`unit_control.rs`) enables its unit (`systemctl enable`), never before;
//! 5. `active.tmp` unlinked (never followed), `symlinkat("../../releases/<hex>", active.tmp)`, the directory
//!    `fsync`ed, renamed over `active`, the directory `fsync`ed;
//! 6. then `generation` written `g` through `write_atomic` (0444): ruling 2, C3, two files in one order. A crash
//!    between leaves the link at `<hex>` and the generation at `n`; a re-run with the expected `n` finishes the job.
//!
//! Every path below `/` is opened beneath its parent's descriptor: no symlink is followed in any component (owner
//! ruling, "writer rules"). [`InstallPorts`] carries the test-only failpoints; production uses [`NoFailpoints`].

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::os::fd::OwnedFd;

use nv_stx_config::bootstrap::{
    INTERIM_PROVIDER_ENTRYPOINTS, INTERIM_PROVIDER_UNITS, InterimProviderUnit,
    PROVIDER_CREDENTIAL_PARENT, interim_provider_account_groups, interim_provider_entrypoint,
    interim_provider_service_account,
};
use nv_stx_config::core_layout::{
    MAX_FRAGMENT_BYTES, RELEASE_ROLE_SYSUSERS, RELEASE_ROLE_TMPFILES, RELEASE_SYSUSERS,
    RoleAccountRow, RoleTmpfilesRow, parse_release_sysusers, parse_role_sysusers,
    parse_role_tmpfiles, role_account, role_tmpfiles,
};
use nv_stx_config::helper::{HostedInstance, MAX_GENERATION};
use nv_stx_package::digest::{Hasher, Sha256Bytes, hex};
use nv_stx_package::manifest::{ArtifactKind, ExecutionClass, FileEntry, FileMode};
use nv_stx_package::pinned::{PinnedManifest, RELEASE_MANIFEST};
use nv_stx_package::upstream_build::{
    MAX_UPSTREAM_BUILD_BYTES, UPSTREAM_BUILD_PATH, UpstreamBuild,
};
use nv_stx_package::verify::MAX_MANIFEST_BYTES;
use nv_stx_package::{ArtifactDigest, ArtifactManifest, DepCode};
use rustix::fs::{
    AtFlags, Dir, FileType, Gid, Mode, OFlags, RenameFlags, ResolveFlags, Stat, Uid, fchmod,
    fchown, fstat, fsync, mkdirat, openat, openat2, readlinkat, renameat, renameat_with, symlinkat,
    unlinkat,
};
use rustix::io::Errno;

use crate::fsview;
use crate::queue::{self, Refusal, errno};
use crate::release::CARD_STATE;
use crate::role_files;
use crate::unit_control::RoleUnit;

/// The agent's staged trees, relative to `/` (SEAM-19 §3.9).
const STAGED_REL: &str = "var/lib/nv-stx/packages/staged";

/// The kept manifest beside a staged tree: `<artifact text>.manifest.json` (the agent's `staged_manifest::SUFFIX`).
const MANIFEST_SUFFIX: &str = ".manifest.json";

/// The code of a staged file or manifest that is not what the agent verified.
pub(crate) const DIGEST_MISMATCH: &str = "DEP_ARTIFACT_DIGEST_MISMATCH";

/// The code of a manifest whose `files[]` names the tree's own [`RELEASE_MANIFEST`] (nv-stx3's ruling B2: a typed
/// refusal, never an overwrite of either).
pub(crate) const LAYOUT_INVALID: &str = "DEP_ARTIFACT_LAYOUT_INVALID";

/// The code of a stale expected generation (SEAM-19 §6; registered by S1.7, owner ruling Q5).
pub(crate) const GENERATION_CONFLICT: &str = "DEP_GENERATION_CONFLICT";

/// The code of a pinned native-dependency whose staged manifest or installed tree is absent (SEAM-19 §6, step 7's
/// registered code).
pub(crate) const DEPENDENCY_MISSING: &str = "DEP_DEPENDENCY_MISSING";

/// The native-dependency trees beneath the release root, and an installation's links to them (joint ruling,
/// 12 November 2026).
const NATIVE_DEPS: &str = "native-deps";

/// A bind link's target, from `installations/<instance>/native-deps/`: three levels up is the state directory.
const DEP_TARGET_PREFIX: &str = "../../../releases/native-deps/";

/// The one role whose release may pin a native-dependency (verified, never bound; the SEAM-19 owner's ruling P2 of
/// 23 November 2026): storage, which loads the CP-012 EC library its release pins.
const STORAGE_ROLE: &str = "storage";

/// The longest `<name>` or `<release_id>` path component.
const MAX_COMPONENT_BYTES: usize = 128;

const ACTIVE: &str = "active";
const ACTIVE_TMP: &str = "active.tmp";
const GENERATION: &str = "generation";

/// The roles directory beneath the state directory (SEAM-19 §3.9 `roles/<role>/`).
const ROLES: &str = "roles";

/// The largest generation file: 16 digits and a newline, with room to see an oversize one.
const MAX_GENERATION_BYTES: u64 = 32;

/// The deepest tree the verifier and the remover walk.
const MAX_TREE_DEPTH: usize = 32;

/// The copy buffer.
const CHUNK: usize = 64 << 10;

/// The owners the rules name: root (uid 0, gid 0 on a card) and the agent's uid (the staged trees' owner).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Owners {
    pub(crate) root_uid: u32,
    pub(crate) root_gid: u32,
    pub(crate) agent_uid: u32,
}

/// Where a test may stop a run as a crash would (the writer does no cleanup when a failpoint fires).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Failpoint {
    /// InstallRelease: file `n` (manifest order, from 0) is complete in `.tmp-<hex>`.
    AfterFile(usize),
    /// InstallRelease: the release's `manifest.json` is complete in `.tmp-<hex>` (ruling B2).
    AfterManifest,
    /// InstallRelease: the tmp tree is complete and synced, before the rename.
    BeforeRename,
    /// ActivateGeneration: `active.tmp` names the new release.
    AfterTmpLink,
    /// ActivateGeneration: `active` was renamed, before the directory `fsync`.
    AfterLinkRename,
    /// ActivateGeneration: the link is durable, before `generation` is written.
    BeforeGeneration,
}

/// The writer's ports: a failpoint hook only tests use.
pub(crate) trait InstallPorts {
    fn failpoint(&mut self, at: Failpoint);
}

/// Production: no failpoint fires.
pub(crate) struct NoFailpoints;

impl InstallPorts for NoFailpoints {
    fn failpoint(&mut self, _at: Failpoint) {}
}

/// `rel` is a plain relative path: no empty, `.` or `..` component, not absolute, no NUL.
fn plain_relative(rel: &str) -> bool {
    !rel.is_empty()
        && !rel.starts_with('/')
        && !rel.contains('\0')
        && rel
            .split('/')
            .all(|c| !c.is_empty() && c != "." && c != "..")
}

/// `s` is one plain path component a native-dependency tree is named by: non-empty, bounded, no `/` or NUL, and no
/// leading `.` (so never `.`, `..`, or a `.tmp-` name the writer uses beside it).
fn plain_component(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_COMPONENT_BYTES
        && !s.starts_with('.')
        && !s.contains('/')
        && !s.contains('\0')
}

/// A bind link's target text for `<name>` at `<release_id>`.
fn dep_target(name: &str, release_id: &str) -> String {
    format!("{DEP_TARGET_PREFIX}{name}/{release_id}")
}

fn dir_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

/// `fd` is a `want` owned by `owner` and not group- or other-writable.
fn trust(fd: &OwnedFd, what: &str, owner: u32, want: FileType) -> Result<Stat, Refusal> {
    let st = fstat(fd).map_err(|e| errno(what, e))?;
    if FileType::from_raw_mode(st.st_mode) != want || st.st_uid != owner || st.st_mode & 0o022 != 0
    {
        return Err(Refusal::refused(format!(
            "{what} is not a {want:?} owned by uid {owner} that only its owner can write"
        )));
    }
    Ok(st)
}

/// Opens the directory `name` beneath `parent` without following a symlink, and checks it.
pub(crate) fn dir_at(parent: &OwnedFd, name: &str, owner: u32) -> Result<OwnedFd, Refusal> {
    let fd = openat(parent, name, dir_flags(), Mode::empty()).map_err(|e| match e {
        Errno::NOTDIR | Errno::LOOP => Refusal::refused(format!(
            "{name} is not a directory reached without a symlink"
        )),
        e => errno(name, e),
    })?;
    trust(&fd, name, owner, FileType::Directory)?;
    Ok(fd)
}

/// `/var/lib/nv-stx`, every component root-owned, opened beneath its parent with no symlink.
pub(crate) fn state_dir(root: &OwnedFd, o: &Owners) -> Result<OwnedFd, Refusal> {
    state_dir_of(root, o.root_uid)
}

/// [`state_dir`] for the owner `root_uid` alone.
fn state_dir_of(root: &OwnedFd, root_uid: u32) -> Result<OwnedFd, Refusal> {
    trust(root, "the root directory", root_uid, FileType::Directory)?;
    let mut cur: Option<OwnedFd> = None;
    for c in CARD_STATE {
        let next = dir_at(cur.as_ref().unwrap_or(root), c, root_uid)?;
        cur = Some(next);
    }
    cur.ok_or_else(|| Refusal::refused("no state directory"))
}

/// A staged-side open failure: a symlink anywhere is a refusal, never followed.
fn staged_err(what: &str, e: Errno) -> Refusal {
    match e {
        Errno::LOOP | Errno::XDEV | Errno::NOTDIR => {
            Refusal::refused(format!("{what} is reached through a symlink"))
        }
        Errno::NOENT => Refusal::refused(format!("{what} is missing")),
        e => errno(what, e),
    }
}

/// The resolution of every staged-side open: beneath the descriptor, no symlink in any component.
fn beneath() -> ResolveFlags {
    ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS
}

/// `fstat` of `rel` beneath `dir` through an `O_PATH|O_NOFOLLOW` descriptor: it opens nothing `rel` names, so a FIFO
/// or device is seen by its type before any real open.
pub(crate) fn stat_beneath(dir: &OwnedFd, rel: &str) -> Result<Stat, Errno> {
    let fd = fsview::retry_eagain(|| {
        openat2(
            dir,
            rel,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
            beneath(),
        )
    })?;
    fstat(&fd)
}

/// A staged file is a regular file of the agent's with exactly one link.
fn staged_ok(st: &Stat, o: &Owners, what: &str) -> Result<(), Refusal> {
    let kind = FileType::from_raw_mode(st.st_mode);
    if kind == FileType::Symlink {
        return Err(Refusal::refused(format!(
            "{what} is reached through a symlink"
        )));
    }
    if kind != FileType::RegularFile {
        return Err(Refusal::refused(format!("{what} is not a regular file")));
    }
    if st.st_uid != o.agent_uid {
        return Err(Refusal::refused(format!(
            "{what} is owned by uid {}, not the agent",
            st.st_uid
        )));
    }
    if st.st_nlink != 1 {
        return Err(Refusal::refused(format!("{what} has more than one link")));
    }
    Ok(())
}

/// Opens the staged file `rel` beneath `dir` for one read (module doc, step 5).
fn open_staged(dir: &OwnedFd, rel: &str, o: &Owners, what: &str) -> Result<File, Refusal> {
    // SEAM-19 INV-DEP-13: no symlink in any component, and a FIFO or device is refused before it is opened
    let st = stat_beneath(dir, rel).map_err(|e| staged_err(what, e))?;
    staged_ok(&st, o, what)?;
    let fd = fsview::open_file(dir, rel).map_err(|e| staged_err(what, e))?;
    let now = fstat(&fd).map_err(|e| errno(what, e))?;
    if (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino) {
        return Err(Refusal::refused(format!(
            "{what} changed while it was opened"
        )));
    }
    staged_ok(&now, o, what)?;
    Ok(File::from(fd))
}

/// The staged directory `packages/staged/`, beneath `/` with no symlink.
fn staged_dir(root: &OwnedFd) -> Result<OwnedFd, Refusal> {
    fsview::open_dir(root, STAGED_REL).map_err(|e| staged_err("the staged directory", e))
}

/// The verified manifest of `artifact`, bound to it, of any kind (module doc, step 2): each caller refuses the kinds it
/// does not take.
fn pinned_any(
    root: &OwnedFd,
    artifact: &ArtifactDigest,
    o: &Owners,
) -> Result<PinnedManifest, Refusal> {
    let staged = staged_dir(root)?;
    let what = "the staged manifest";
    let f = open_staged(&staged, &format!("{artifact}{MANIFEST_SUFFIX}"), o, what)?;
    let mut bytes = Vec::new();
    f.take(MAX_MANIFEST_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| Refusal::transient(format!("{what}: {}", e.kind())))?;
    // SEAM-19 INV-DEP-13: the manifest is the verified one only when its bytes hash to the artifact digest
    PinnedManifest::open(&bytes, artifact)
        .map_err(|r| Refusal::coded(r.code.as_str(), format!("{what}: {}", r.detail)))
}

/// The verified manifest of `artifact`, bound to it, of kind provider or plugin (module doc, step 2): the releases an
/// installation's `active` link may name. Also the source of a provider's `ExecStart=` (`exec_start.rs`, S2.2 task
/// 5d-b-1).
pub(crate) fn pinned(
    root: &OwnedFd,
    artifact: &ArtifactDigest,
    o: &Owners,
) -> Result<PinnedManifest, Refusal> {
    let m = pinned_any(root, artifact, o)?;
    // SEAM-19 INV-DEP-20: core goes only through the core updater (Q7)
    if !matches!(m.kind(), ArtifactKind::Provider | ArtifactKind::Plugin) {
        return Err(Refusal::refused(format!(
            "a {:?} artifact is not a release an installation runs (provider and plugin only)",
            m.kind()
        )));
    }
    Ok(m)
}

/// The verified manifest of `artifact`, of a kind InstallRelease installs: provider, plugin (Q7), native-dependency
/// (joint ruling, 12 November 2026), kms-service (the SEAM-19 co-owners' ruling 3, 13 November 2026), data-service
/// (storage admission without an agent restart, PR2; the XO's q134) or third-party-runtime (the TiKV and PD members,
/// OQ-D0-17 (B) slice 2). A kms-service, data-service or third-party-runtime release takes the same walk to
/// `releases/<hex>` as a provider's and stays inert there: only [`activate_role`] writes `roles/<role>/`, and nothing
/// here starts or enables a unit.
fn installable(
    root: &OwnedFd,
    artifact: &ArtifactDigest,
    o: &Owners,
) -> Result<PinnedManifest, Refusal> {
    let m = pinned_any(root, artifact, o)?;
    // SEAM-19 INV-DEP-20: core goes only through the core updater
    if !matches!(
        m.kind(),
        ArtifactKind::Provider
            | ArtifactKind::Plugin
            | ArtifactKind::NativeDependency
            | ArtifactKind::KmsService
            | ArtifactKind::DataService
            | ArtifactKind::ThirdPartyRuntime
    ) {
        return Err(Refusal::refused(format!(
            "a {:?} artifact is not installed by InstallRelease (provider and plugin only, plus native-dependency, kms-service, data-service and third-party-runtime)",
            m.kind()
        )));
    }
    Ok(m)
}

/// The staged tree of `m`, `packages/staged/<artifact>/`, beneath `/` with no symlink: a directory of the agent's.
fn staged_tree(root: &OwnedFd, m: &PinnedManifest, o: &Owners) -> Result<OwnedFd, Refusal> {
    let staged = staged_dir(root)?;
    let tree = m.digest().to_string();
    let src_root =
        fsview::open_dir(&staged, &tree).map_err(|e| staged_err("the staged tree", e))?;
    let st = fstat(&src_root).map_err(|e| errno("the staged tree", e))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory || st.st_uid != o.agent_uid {
        return Err(Refusal::refused(
            "the staged tree is not a directory of the agent's",
        ));
    }
    Ok(src_root)
}

/// The `third-party-runtime` rules (module doc, step 2a; OQ-D0-17 (B) slice 2), checked from the verified manifest and
/// the staged upstream build record before anything is written:
/// - the class is `third-party-runtime`;
/// - `units[]` names exactly one unit, and it is a [`ROLE_UNITS`](crate::unit_control::ROLE_UNITS) row of this kind
///   (`nv-stx-tikv.service` or `nv-stx-pd.service`): none, both, or any other unit is refused;
/// - the one entrypoint is that row's `bin/<entrypoint>`;
/// - the interim upstream build record (OD-DEP-30, `nv_stx_package::upstream_build`) is listed `0444`, read once from
///   the staged tree with no symlink followed, its size and SHA-256 the listed ones, and it parses; then it binds the
///   entrypoint: its `binary_sha256` must be the entrypoint's `files[].sha256`, which step 5 holds the copied bytes to.
///   A binary whose digest differs from the record is `DEP_ARTIFACT_DIGEST_MISMATCH`.
fn third_party_rules(root: &OwnedFd, m: &PinnedManifest, o: &Owners) -> Result<(), Refusal> {
    let mf = m.manifest();
    if mf.execution_class != ExecutionClass::ThirdPartyRuntime {
        return Err(Refusal::refused(format!(
            "a third-party-runtime release has execution_class third-party-runtime, not {:?}",
            mf.execution_class
        )));
    }
    // SEAM-19 INV-DEP-20: the release names exactly one member unit, so one install never stands for two roles
    let [u] = mf.units.as_slice() else {
        return Err(Refusal::refused(format!(
            "a third-party-runtime release lists exactly one of nv-stx-tikv.service and nv-stx-pd.service, not {} units",
            mf.units.len()
        )));
    };
    let Some(row) = crate::unit_control::role_unit(&u.unit)
        .filter(|r| r.kind == ArtifactKind::ThirdPartyRuntime)
    else {
        return Err(Refusal::refused(format!(
            "{} is not a third-party-runtime role unit (nv-stx-tikv.service or nv-stx-pd.service)",
            u.unit
        )));
    };
    let bin = format!("bin/{}", row.entrypoint);
    if !matches!(m.entrypoints(), [e] if e.path == bin) {
        return Err(Refusal::refused(format!(
            "a {} release has exactly one entrypoint, {bin}",
            row.unit
        )));
    }
    let what = "the staged upstream build record";
    let Some(f) = m
        .files()
        .iter()
        .find(|f| f.path == UPSTREAM_BUILD_PATH && f.mode == FileMode::ReadOnly)
    else {
        return Err(Refusal::refused(format!(
            "a third-party-runtime release lists its upstream build record {UPSTREAM_BUILD_PATH} 0444 (OD-DEP-30)"
        )));
    };
    if f.size > MAX_UPSTREAM_BUILD_BYTES {
        return Err(Refusal::refused(format!(
            "{UPSTREAM_BUILD_PATH} is listed at {} bytes, above {MAX_UPSTREAM_BUILD_BYTES}",
            f.size
        )));
    }
    let tree = staged_tree(root, m, o)?;
    // SEAM-19 INV-DEP-13: the record read is the verified record, or nothing is installed
    let src = open_staged(&tree, UPSTREAM_BUILD_PATH, o, what)?;
    let mut bytes = Vec::new();
    src.take(f.size.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| Refusal::transient(format!("{what}: {}", e.kind())))?;
    let mut h = Hasher::new();
    h.update(&bytes);
    if u64::try_from(bytes.len()).ok() != Some(f.size) || hex(&h.finish()) != f.sha256 {
        return Err(Refusal::coded(
            DIGEST_MISMATCH,
            format!("{what} does not match the verified manifest"),
        ));
    }
    let rec = UpstreamBuild::parse(&bytes).map_err(|e| Refusal::refused(format!("{what}: {e}")))?;
    // SEAM-19 OD-DEP-30: the interim binding, as INV-DEP-51's for a Rust record: the recorded binary is the entrypoint
    rec.bind(mf)
        .map_err(|e| Refusal::coded(DIGEST_MISMATCH, format!("{UPSTREAM_BUILD_PATH}: {e}")))?;
    tracing::info!(
        svc = "agent",
        instance = "nv-stx-helper",
        origin = "core",
        f.unit = row.unit,
        f.component = rec.component.as_str(),
        f.version = rec.version.as_str(),
        "drain-queue: third-party-runtime release bound to its upstream build record"
    );
    Ok(())
}

/// The tree a manifest describes: its files by path and every directory they imply, and the kind that sets the modes.
struct Expect<'a> {
    files: BTreeMap<&'a str, &'a FileEntry>,
    dirs: BTreeSet<&'a str>,
    kind: ArtifactKind,
    /// The pinned manifest bytes a release tree carries as its top-level [`RELEASE_MANIFEST`] (ruling B2): written by
    /// InstallRelease, and when present in an existing tree they must be exactly these bytes, root 0444. `None` for a
    /// native-dependency tree, which is named by `<name>/<release_id>`, not by a digest, and carries none.
    manifest: Option<&'a [u8]>,
}

impl Expect<'_> {
    /// The installed mode of `f`: the manifest's 0444 or 0555; 0644 for every native-dependency file, which the
    /// native-dependency rules have already held to `0444` in the manifest (never an execute bit).
    const fn mode(&self, f: &FileEntry) -> u32 {
        match (self.kind, f.mode) {
            (ArtifactKind::NativeDependency, _) => 0o644,
            (_, FileMode::ReadOnly) => 0o444,
            (_, FileMode::Executable) => 0o555,
        }
    }
}

/// The native-dependency rules of the joint ruling (12 November 2026): `<name>` and `<release_id>` each one plain path
/// component, no entrypoint, no `0555` file and nothing under `bin/`.
fn native_rules(m: &PinnedManifest) -> Result<(), Refusal> {
    let mf = m.manifest();
    for (what, v) in [("name", &mf.name), ("release_id", &mf.release_id)] {
        // SEAM-19 INV-DEP-36: a tree is named only by components the verified manifest gives, never a path
        if !plain_component(v) {
            return Err(Refusal::refused(format!(
                "the native-dependency {what} {v:?} is not one plain path component"
            )));
        }
    }
    // SEAM-19 INV-DEP-36: a native-dependency is data a provider loads, never code the card runs
    if let Some(e) = m.entrypoints().first() {
        return Err(Refusal::refused(format!(
            "a native-dependency lists no entrypoint, and this one lists {}",
            e.path
        )));
    }
    for f in m.files() {
        if f.mode != FileMode::ReadOnly {
            return Err(Refusal::refused(format!(
                "{} is listed executable: a native-dependency carries no execute bit",
                f.path
            )));
        }
        if f.path == "bin" || f.path.starts_with("bin/") {
            return Err(Refusal::refused(format!(
                "{} is under bin/: a native-dependency installs nothing there",
                f.path
            )));
        }
    }
    Ok(())
}

fn expect(m: &PinnedManifest) -> Result<Expect<'_>, Refusal> {
    if m.kind() == ArtifactKind::NativeDependency {
        native_rules(m)?;
    }
    let mut files = BTreeMap::new();
    let mut dirs = BTreeSet::new();
    for f in m.files() {
        if !plain_relative(&f.path) {
            return Err(Refusal::refused(format!(
                "{} is not a plain relative path",
                f.path
            )));
        }
        // ruling B2: the tree's top-level manifest.json is the pinned manifest itself, never a listed payload file (whose
        // bytes could not be the bytes that hash to the digest), for every kind
        if f.path == RELEASE_MANIFEST {
            return Err(Refusal::coded(
                LAYOUT_INVALID,
                format!(
                    "files[] lists {RELEASE_MANIFEST}, which the installed release reserves for its manifest"
                ),
            ));
        }
        if files.insert(f.path.as_str(), f).is_some() {
            return Err(Refusal::refused(format!("{} is listed twice", f.path)));
        }
        if let Some((parent, _)) = f.path.rsplit_once('/') {
            dirs.extend(fsview::prefixes(parent));
        }
    }
    if let Some(both) = files.keys().find(|p| dirs.contains(*p)) {
        return Err(Refusal::refused(format!(
            "{both} is listed as a file and implied as a directory"
        )));
    }
    Ok(Expect {
        files,
        dirs,
        kind: m.kind(),
        manifest: (m.kind() != ArtifactKind::NativeDependency).then(|| m.bytes()),
    })
}

/// One read pass of at most `size + 1` bytes: hashed, and copied into `dst` when given.
fn copy_hashed(
    src: &mut File,
    mut dst: Option<&mut File>,
    size: u64,
) -> std::io::Result<(u64, Sha256Bytes)> {
    let mut h = Hasher::new();
    let mut buf = vec![0u8; CHUNK];
    let mut src = src.take(size.saturating_add(1));
    let mut n: u64 = 0;
    loop {
        let k = match src.read(&mut buf) {
            Ok(0) => break,
            Ok(k) => k,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let chunk = buf.get(..k).unwrap_or_default();
        h.update(chunk);
        if let Some(d) = dst.as_deref_mut() {
            d.write_all(chunk)?;
        }
        n = n.saturating_add(u64::try_from(k).unwrap_or(u64::MAX));
    }
    Ok((n, h.finish()))
}

/// Checks the release tree `dir` against `exp`: exactly the listed files, each root-owned, one link, its exact mode,
/// size and SHA-256; exactly the implied directories, root-owned 0755; nothing else.
fn verify_release(dir: &OwnedFd, exp: &Expect<'_>, o: &Owners) -> Result<(), String> {
    let st = fstat(dir).map_err(|e| format!("fstat: {e}"))?;
    if st.st_uid != o.root_uid || st.st_gid != o.root_gid || st.st_mode & 0o7777 != 0o755 {
        return Err("the release directory is not root 0755".into());
    }
    let mut seen = 0usize;
    walk(dir, "", exp, o, 0, &mut seen)?;
    if seen != exp.files.len() {
        return Err(format!(
            "{} of {} listed files are present",
            seen,
            exp.files.len()
        ));
    }
    Ok(())
}

fn walk(
    dir: &OwnedFd,
    prefix: &str,
    exp: &Expect<'_>,
    o: &Owners,
    depth: usize,
    seen: &mut usize,
) -> Result<(), String> {
    if depth > MAX_TREE_DEPTH {
        return Err("the tree is deeper than any manifest".into());
    }
    for entry in Dir::read_from(dir).map_err(|e| format!("{prefix}: {e}"))? {
        let entry = entry.map_err(|e| format!("{prefix}: {e}"))?;
        let raw = entry.file_name();
        if raw == c"." || raw == c".." {
            continue;
        }
        let name = raw
            .to_str()
            .map_err(|_| format!("{prefix}: a name that is not UTF-8"))?;
        let rel = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        let p = openat(
            dir,
            name,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| format!("{rel}: {e}"))?;
        let st = fstat(&p).map_err(|e| format!("{rel}: {e}"))?;
        if st.st_uid != o.root_uid || st.st_gid != o.root_gid {
            return Err(format!("{rel} is not owned by root"));
        }
        let perm = st.st_mode & 0o7777;
        match FileType::from_raw_mode(st.st_mode) {
            FileType::Directory => {
                if !exp.dirs.contains(rel.as_str()) || perm != 0o755 {
                    return Err(format!("{rel} is not a listed 0755 directory"));
                }
                let d = openat(dir, name, dir_flags(), Mode::empty())
                    .map_err(|e| format!("{rel}: {e}"))?;
                walk(&d, &rel, exp, o, depth.saturating_add(1), seen)?;
            }
            FileType::RegularFile if prefix.is_empty() && name == RELEASE_MANIFEST => {
                // ruling B2: present, the tree's manifest is exactly the pinned bytes, root 0444, one link; absent is a
                // tree installed before the rule (kept as it is: a reader that needs the file refuses such a tree)
                let want = exp.manifest.ok_or_else(|| format!("{rel} is not listed"))?;
                let len = u64::try_from(want.len()).unwrap_or(u64::MAX);
                if perm != 0o444 || u64::try_from(st.st_size).ok() != Some(len) || st.st_nlink != 1
                {
                    return Err(format!("{rel} differs in mode, size or links"));
                }
                let fd = openat(
                    dir,
                    name,
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|e| format!("{rel}: {e}"))?;
                let (n, d) = copy_hashed(&mut File::from(fd), None, len)
                    .map_err(|e| format!("{rel}: {}", e.kind()))?;
                if n != len || d != nv_stx_package::sha256(want) {
                    return Err(format!("{rel} is not the pinned manifest"));
                }
            }
            FileType::RegularFile => {
                let f = exp
                    .files
                    .get(rel.as_str())
                    .ok_or_else(|| format!("{rel} is not listed"))?;
                if perm != exp.mode(f)
                    || u64::try_from(st.st_size).ok() != Some(f.size)
                    || st.st_nlink != 1
                {
                    return Err(format!("{rel} differs in mode, size or links"));
                }
                let fd = openat(
                    dir,
                    name,
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|e| format!("{rel}: {e}"))?;
                let (n, d) = copy_hashed(&mut File::from(fd), None, f.size)
                    .map_err(|e| format!("{rel}: {}", e.kind()))?;
                if n != f.size || hex(&d) != f.sha256 {
                    return Err(format!("{rel} differs in its bytes"));
                }
                *seen = seen.saturating_add(1);
            }
            other => return Err(format!("{rel} is a {other:?}")),
        }
    }
    Ok(())
}

/// Removes `name` beneath `parent`: a file or symlink itself (never its target), a directory depth-first through
/// descriptors opened `O_NOFOLLOW`. Absent is done.
fn remove_tree(parent: &OwnedFd, name: &CStr, depth: usize) -> Result<(), Errno> {
    match unlinkat(parent, name, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => return Ok(()),
        Err(Errno::ISDIR | Errno::PERM) => {}
        Err(e) => return Err(e),
    }
    if depth > MAX_TREE_DEPTH {
        return Err(Errno::LOOP);
    }
    let dir = openat(parent, name, dir_flags(), Mode::empty())?;
    let mut names: Vec<CString> = Vec::new();
    for e in Dir::read_from(&dir)? {
        let e = e?;
        let n = e.file_name();
        if n != c"." && n != c".." {
            names.push(n.to_owned());
        }
    }
    for n in &names {
        remove_tree(&dir, n, depth.saturating_add(1))?;
    }
    match unlinkat(parent, name, AtFlags::REMOVEDIR) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(e),
    }
}

fn remove_named(parent: &OwnedFd, name: &str) -> Result<(), Errno> {
    let c = CString::new(name).map_err(|_| Errno::INVAL)?;
    remove_tree(parent, &c, 0)
}

pub(crate) fn chown_root(
    fd: &impl std::os::fd::AsFd,
    o: &Owners,
    what: &str,
) -> Result<(), Refusal> {
    fchown(
        fd,
        Some(Uid::from_raw(o.root_uid)),
        Some(Gid::from_raw(o.root_gid)),
    )
    .map_err(|e| errno(what, e))
}

/// Creates every directory of `parent_rel` beneath `top` (0755, root), remembering each descriptor in `dirs`.
fn ensure_dirs(
    top: &OwnedFd,
    parent_rel: &str,
    dirs: &mut BTreeMap<String, OwnedFd>,
    o: &Owners,
) -> Result<(), Refusal> {
    for pre in fsview::prefixes(parent_rel) {
        if dirs.contains_key(pre) {
            continue;
        }
        let fd = {
            let (par, name) = match pre.rsplit_once('/') {
                Some((a, b)) => (
                    dirs.get(a)
                        .ok_or_else(|| Refusal::refused(format!("{a} was not created")))?,
                    b,
                ),
                None => (top, pre),
            };
            mkdirat(par, name, Mode::from_raw_mode(0o700)).map_err(|e| errno(pre, e))?;
            openat(par, name, dir_flags(), Mode::empty()).map_err(|e| errno(pre, e))?
        };
        chown_root(&fd, o, pre)?;
        fchmod(&fd, Mode::from_raw_mode(0o755)).map_err(|e| errno(pre, e))?;
        dirs.insert(pre.to_owned(), fd);
    }
    Ok(())
}

/// Step 5: every manifest file, copied once and hashed, into the tmp tree `top`.
fn copy_tree(
    root: &OwnedFd,
    m: &PinnedManifest,
    exp: &Expect<'_>,
    top: &OwnedFd,
    o: &Owners,
    ports: &mut dyn InstallPorts,
) -> Result<(), Refusal> {
    let src_root = staged_tree(root, m, o)?;
    let mut dirs: BTreeMap<String, OwnedFd> = BTreeMap::new();
    for (i, f) in m.files().iter().enumerate() {
        let (parent_rel, name) = match f.path.rsplit_once('/') {
            Some((p, n)) => (Some(p), n),
            None => (None, f.path.as_str()),
        };
        if let Some(p) = parent_rel {
            ensure_dirs(top, p, &mut dirs, o)?;
        }
        let parent = match parent_rel {
            Some(p) => dirs
                .get(p)
                .ok_or_else(|| Refusal::refused(format!("{p} was not created")))?,
            None => top,
        };
        // SEAM-19 INV-DEP-13: only the manifest's files are read, each from the staged tree with no symlink followed
        let mut src = open_staged(&src_root, &f.path, o, &format!("staged {}", f.path))?;
        let size = src
            .metadata()
            .map_err(|e| Refusal::transient(format!("{}: {}", f.path, e.kind())))?
            .len();
        if size != f.size {
            return Err(Refusal::coded(
                DIGEST_MISMATCH,
                format!("staged {} is not the size the manifest lists", f.path),
            ));
        }
        let dfd = openat(
            parent,
            name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|e| errno(&f.path, e))?;
        let mut dst = File::from(dfd);
        let (n, digest) = copy_hashed(&mut src, Some(&mut dst), f.size)
            .map_err(|e| Refusal::transient(format!("{}: {}", f.path, e.kind())))?;
        // SEAM-19 INV-DEP-13: the copied bytes are the verified bytes, or nothing is installed
        if n != f.size || hex(&digest) != f.sha256 {
            return Err(Refusal::coded(
                DIGEST_MISMATCH,
                format!("staged {} does not match the verified manifest", f.path),
            ));
        }
        dst.sync_all()
            .map_err(|e| Refusal::transient(format!("{}: {}", f.path, e.kind())))?;
        // SEAM-19 INV-DEP-36: code is root-owned and read-only; the mode is the manifest's (0644 for a native-dependency,
        // never executable), never the staged one
        chown_root(&dst, o, &f.path)?;
        fchmod(&dst, Mode::from_raw_mode(exp.mode(f))).map_err(|e| errno(&f.path, e))?;
        ports.failpoint(Failpoint::AfterFile(i));
    }
    // ruling B2: the pinned manifest bytes, inside the tmp tree, so the release appears with them or not at all (the
    // caller fsyncs `top` and renames it after this returns)
    if let Some(bytes) = exp.manifest {
        let dfd = openat(
            top,
            RELEASE_MANIFEST,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|e| errno(RELEASE_MANIFEST, e))?;
        let mut dst = File::from(dfd);
        dst.write_all(bytes)
            .and_then(|()| dst.sync_all())
            .map_err(|e| Refusal::transient(format!("{RELEASE_MANIFEST}: {}", e.kind())))?;
        chown_root(&dst, o, RELEASE_MANIFEST)?;
        fchmod(&dst, Mode::from_raw_mode(0o444)).map_err(|e| errno(RELEASE_MANIFEST, e))?;
        ports.failpoint(Failpoint::AfterManifest);
    }
    for (rel, fd) in dirs.iter().rev() {
        fsync(fd).map_err(|e| errno(rel, e))?;
    }
    Ok(())
}

/// Where an installed tree goes: `leaf` beneath the open directory `parent`, shown as `shown` (below the state
/// directory).
struct Dest<'a> {
    parent: &'a OwnedFd,
    leaf: &'a str,
    shown: String,
}

/// What InstallRelease did: its detail, and the provider instance whose account the installed release's checked
/// `sysusers.d` fragment declares, which the caller applies next (module doc, step 7); `None` when it carries none.
#[derive(Debug)]
pub(crate) struct Installed {
    pub(crate) detail: String,
    pub(crate) sysusers: Option<&'static str>,
    /// Step 7b: the role account whose checked [`RELEASE_ROLE_SYSUSERS`] fragment the installed data-service release
    /// carries, which the caller applies next; `None` when it carries none.
    pub(crate) role_sysusers: Option<&'static str>,
    /// Step 7c: whether the installed data-service release carries a checked [`RELEASE_ROLE_TMPFILES`] fragment, which
    /// the caller applies after the role account.
    pub(crate) role_tmpfiles: bool,
    /// Step 7d: whether the release's role files (storage's [`role_files::STORAGE_ROLE_FILES`] or the lb's
    /// [`role_files::LB_ROLE_FILES`]) were checked and written to their destinations, after which the caller runs one
    /// `systemctl daemon-reload`.
    pub(crate) role_files: bool,
}

/// The one account a release's fragment may declare, derived from the verified manifest and the compiled tables.
struct Account {
    instance: &'static str,
    user: &'static str,
    groups: &'static [&'static str],
}

/// Step 7's manifest half: `None` when the manifest lists no fragment.
fn fragment_account(m: &PinnedManifest) -> Result<Option<Account>, Refusal> {
    let Some(f) = m.files().iter().find(|f| f.path == RELEASE_SYSUSERS) else {
        return Ok(None);
    };
    // §3.4 and the §3.2 account rule: only a provider release brings an account, and only its own instance's
    if m.kind() != ArtifactKind::Provider || f.mode != FileMode::ReadOnly {
        return Err(Refusal::refused(format!(
            "{RELEASE_SYSUSERS} is admitted only as a 0444 file of a provider release"
        )));
    }
    let named: Vec<&'static str> = INTERIM_PROVIDER_ENTRYPOINTS
        .iter()
        .filter(|(_, e)| {
            let bin = format!("bin/{e}");
            m.entrypoints().iter().any(|x| x.path == bin)
        })
        .map(|&(i, _)| i)
        .collect();
    let [instance] = named[..] else {
        return Err(Refusal::refused(format!(
            "a release with {RELEASE_SYSUSERS} names {} provider instances by its entrypoints, not exactly one",
            named.len()
        )));
    };
    // an account the helper creates itself at Start has that one source: its release brings none, as an older helper
    // (which has no account for the instance) refuses one too
    if INTERIM_PROVIDER_UNITS
        .iter()
        .any(|r| r.instance == instance && r.helper_account.is_some())
    {
        return Err(Refusal::refused(format!(
            "{instance}'s account is created by the helper at its Start; its release carries no {RELEASE_SYSUSERS}"
        )));
    }
    match (
        interim_provider_service_account(instance),
        interim_provider_account_groups(instance),
    ) {
        (Some((user, group)), Some(groups)) if user == group => Ok(Some(Account {
            instance,
            user,
            groups,
        })),
        _ => Err(Refusal::refused(format!(
            "{instance} has no service account its release may create"
        ))),
    }
}

/// Step 7's fragment half: the installed `releases/<leaf>/`[`RELEASE_SYSUSERS`] declares exactly `a`'s account.
fn check_fragment(releases: &OwnedFd, leaf: &str, a: &Account) -> Result<(), Refusal> {
    let what = format!("releases/{leaf}/{RELEASE_SYSUSERS}");
    let tree = openat(releases, leaf, dir_flags(), Mode::empty()).map_err(|e| errno(&what, e))?;
    let fd = fsview::open_file(&tree, RELEASE_SYSUSERS).map_err(|e| errno(&what, e))?;
    let bytes = fsview::read_bounded(fd, MAX_FRAGMENT_BYTES).map_err(|e| errno(&what, e))?;
    parse_release_sysusers(&bytes, a.user, a.groups).map_err(|e| {
        Refusal::refused(format!(
            "{what} is not {}'s account {} ({e})",
            a.instance, a.user
        ))
    })?;
    Ok(())
}

/// Step 7b's manifest half (module doc): the [`ROLE_ACCOUNTS`](nv_stx_config::core_layout::ROLE_ACCOUNTS) row whose
/// account a data-service release's [`RELEASE_ROLE_SYSUSERS`] declares, derived from the verified manifest's
/// `units[]` and the compiled tables only; `None` when the manifest lists no such fragment.
fn role_fragment_row(m: &PinnedManifest) -> Result<Option<&'static RoleAccountRow>, Refusal> {
    role_release_row(m, RELEASE_ROLE_SYSUSERS, role_account, |r| {
        (r.unit, r.account)
    })
}

/// A role release's [`RELEASE_ROLE_TMPFILES`] as its pinned manifest lists it: the entry (size and SHA-256) and the
/// compiled row it is held to.
type ListedTmpfiles<'m> = (&'m FileEntry, &'static RoleTmpfilesRow);

/// Step 7c's manifest half (module doc), shared with the role start: the manifest's entry for a data-service release's
/// [`RELEASE_ROLE_TMPFILES`] and the [`ROLE_TMPFILES`](nv_stx_config::core_layout::ROLE_TMPFILES) row it is held to,
/// derived like step 7b's; `None` when the manifest lists no such fragment.
fn listed_tmpfiles(m: &PinnedManifest) -> Result<Option<ListedTmpfiles<'_>>, Refusal> {
    let row = role_release_row(m, RELEASE_ROLE_TMPFILES, role_tmpfiles, |r| {
        (r.unit, r.account)
    })?;
    Ok(row.and_then(|row| {
        m.files()
            .iter()
            .find(|f| f.path == RELEASE_ROLE_TMPFILES)
            .map(|f| (f, row))
    }))
}

/// Steps 7b and 7c's shared manifest rule: when the verified manifest lists `path`, it is a 0444 file of a data-service
/// release or (TPR first install) a third-party-runtime release whose `units[]` names exactly one unit with a compiled
/// row (`lookup`), and that unit's `ROLE_UNITS` row is a role of the release's own kind running as the row's account
/// (`unit_account`).
fn role_release_row<R>(
    m: &PinnedManifest,
    path: &str,
    lookup: fn(&str) -> Option<&'static R>,
    unit_account: fn(&R) -> (&'static str, &'static str),
) -> Result<Option<&'static R>, Refusal> {
    let Some(f) = m.files().iter().find(|f| f.path == path) else {
        return Ok(None);
    };
    // SEAM-19 INV-DEP-12: only a data-service or (TPR first install) third-party-runtime release brings a role fragment,
    // as a 0444 file of its verified tree
    if !matches!(
        m.kind(),
        ArtifactKind::DataService | ArtifactKind::ThirdPartyRuntime
    ) || f.mode != FileMode::ReadOnly
    {
        return Err(Refusal::refused(format!(
            "{path} is admitted only as a 0444 file of a data-service release or a third-party-runtime release"
        )));
    }
    let rows: Vec<&'static R> = m
        .manifest()
        .units
        .iter()
        .filter_map(|u| lookup(&u.unit))
        .collect();
    let [row] = rows[..] else {
        return Err(Refusal::refused(format!(
            "a release with {path} lists {} role units with a compiled row, not exactly one",
            rows.len()
        )));
    };
    let (unit, account) = unit_account(row);
    // SEAM-19 INV-DEP-12: the account is the one the compiled role unit runs as (its User=), never another role's, and
    // the unit is a role of the release's own kind
    match crate::unit_control::role_unit(unit) {
        Some(r) if r.kind == m.kind() && r.account == account => Ok(Some(row)),
        _ => Err(Refusal::refused(format!(
            "{unit} is not a {:?} role unit running as {account}",
            m.kind()
        ))),
    }
}

/// Step 7b's fragment half: the installed `releases/<leaf>/`[`RELEASE_ROLE_SYSUSERS`] declares exactly `row`'s
/// account, memberships and created groups ([`parse_role_sysusers`]); one line outside them refuses it all.
fn check_role_fragment(
    releases: &OwnedFd,
    leaf: &str,
    row: &RoleAccountRow,
) -> Result<(), Refusal> {
    let what = format!("releases/{leaf}/{RELEASE_ROLE_SYSUSERS}");
    let tree = openat(releases, leaf, dir_flags(), Mode::empty()).map_err(|e| errno(&what, e))?;
    let fd = fsview::open_file(&tree, RELEASE_ROLE_SYSUSERS).map_err(|e| errno(&what, e))?;
    let bytes = fsview::read_bounded(fd, MAX_FRAGMENT_BYTES).map_err(|e| errno(&what, e))?;
    // SEAM-19 INV-DEP-12: every line is checked before anything is applied; a refusal runs no systemd-sysusers
    parse_role_sysusers(&bytes, row).map_err(|e| {
        Refusal::refused(format!(
            "{what} is not {}'s role account {} ({e})",
            row.unit, row.account
        ))
    })?;
    Ok(())
}

/// Step 7c's fragment half and the start's re-check, keyed by the release's pinned manifest (`listed`, from
/// [`listed_tmpfiles`]; nv-stx3's exact-match ruling, 22 November 2026): the release tree `tree` (shown as `shown`) must
/// carry [`RELEASE_ROLE_TMPFILES`] exactly when its manifest lists it. Listed, the file, read with no symlink in any
/// component, must be a regular file owned by `root_uid` that no one else can write, of the listed size and SHA-256,
/// and must pass [`parse_role_tmpfiles`] for the listed row; one line off the row, or one row line missing, refuses it
/// all, so nothing is applied. `Ok(true)` when it is listed and passes; `Ok(false)` when it is neither listed nor
/// present; a refusal when it is listed but missing, present but unlisted, or anything above fails.
fn check_role_tmpfiles(
    tree: &OwnedFd,
    shown: &str,
    listed: Option<ListedTmpfiles<'_>>,
    root_uid: u32,
) -> Result<bool, Refusal> {
    let what = format!("{shown}/{RELEASE_ROLE_TMPFILES}");
    let fd = match fsview::open_file(tree, RELEASE_ROLE_TMPFILES) {
        Ok(fd) => Some(fd),
        // absent, or a plain file where a directory of its path would be: no fragment (a symlink is ELOOP, refused)
        Err(Errno::NOENT | Errno::NOTDIR) => None,
        Err(e) => return Err(errno(&what, e)),
    };
    // SEAM-19 INV-DEP-13: the manifest decides; a fragment it does not list is refused, never ignored
    let (fd, (entry, row)) = match (fd, listed) {
        (None, None) => return Ok(false),
        (None, Some(_)) => {
            return Err(Refusal::refused(format!(
                "{what} is listed in the release's manifest but missing"
            )));
        }
        (Some(_), None) => {
            return Err(Refusal::refused(format!(
                "{what} is present but the release's manifest does not list it"
            )));
        }
        (Some(fd), Some(l)) => (fd, l),
    };
    trust(&fd, &what, root_uid, FileType::RegularFile)?;
    let bytes = fsview::read_bounded(fd, MAX_FRAGMENT_BYTES).map_err(|e| errno(&what, e))?;
    if u64::try_from(bytes.len()).ok() != Some(entry.size)
        || hex(&nv_stx_package::sha256(&bytes)) != entry.sha256
    {
        return Err(Refusal::refused(format!(
            "{what} does not match the size and SHA-256 its manifest lists"
        )));
    }
    // SEAM-19 INV-DEP-12: every line is checked before anything is applied; a refusal runs no systemd-tmpfiles
    parse_role_tmpfiles(&bytes, row).map_err(|e| {
        Refusal::refused(format!(
            "{what} is not exactly {}'s compiled role directories ({e})",
            row.unit
        ))
    })?;
    Ok(true)
}

/// Step 7c, present-but-unlisted (module doc): a staged tree carrying [`RELEASE_ROLE_TMPFILES`] that its manifest does
/// not list is refused before anything is written. No staged tree is no refusal here: step 3 then verifies an
/// existing release (which refuses any unlisted file) or step 5 refuses the missing tree.
fn no_unlisted_staged_tmpfiles(root: &OwnedFd, m: &PinnedManifest) -> Result<(), Refusal> {
    let staged = staged_dir(root)?;
    let tree = match fsview::open_dir(&staged, &m.digest().to_string()) {
        Ok(t) => t,
        Err(Errno::NOENT) => return Ok(()),
        Err(e) => return Err(staged_err("the staged tree", e)),
    };
    match stat_beneath(&tree, RELEASE_ROLE_TMPFILES) {
        Err(Errno::NOENT | Errno::NOTDIR) => Ok(()),
        _ => Err(Refusal::refused(format!(
            "the staged {RELEASE_ROLE_TMPFILES} is present but the release's manifest does not list it"
        ))),
    }
}

/// Step 7d's staged half (module doc; [`role_files`]), for a role release (storage, the lb, TiKV or PD) only, before
/// anything is written: nothing sits under the staged tree's set prefix ([`role_files::RELEASE_ROLE_FILES`], or
/// `units` for TiKV and PD) but the rows its manifest lists (`listed`:
/// every row of its role's set, from [`role_files::listed`]), and nothing at all when it lists none. No staged tree is
/// no refusal here, as in [`no_unlisted_staged_tmpfiles`].
fn no_unlisted_staged_role_files(
    root: &OwnedFd,
    m: &PinnedManifest,
    listed: bool,
) -> Result<(), Refusal> {
    let Some(set) = role_files::role_set(m) else {
        return Ok(());
    };
    let staged = staged_dir(root)?;
    let tree = match fsview::open_dir(&staged, &m.digest().to_string()) {
        Ok(t) => t,
        Err(Errno::NOENT) => return Ok(()),
        Err(e) => return Err(staged_err("the staged tree", e)),
    };
    let what = format!("the staged {}", set.prefix);
    // SEAM-19 OD-DEP-06: an unlisted file under the prefix refuses the release, never ignored
    match fsview::open_dir(&tree, set.prefix) {
        Err(Errno::NOENT) => Ok(()),
        Ok(dir) if listed => role_files::only_rows(set, &dir, &what),
        Ok(_) => Err(Refusal::refused(format!(
            "{what} is present but the release's manifest lists no role file"
        ))),
        Err(Errno::NOTDIR) => Err(Refusal::refused(format!(
            "{what} is not a directory of the listed role files"
        ))),
        Err(e) => Err(staged_err(&what, e)),
    }
}

/// The role start's half of step 7c (nv-stx3's ruling Q4 and the exact-match ruling): the active release `release` of
/// `row`'s role unit (the release `roles/<role>/active` names, which the caller resolved) re-checked against the same
/// manifest entry InstallRelease used, every time: its installed [`RELEASE_MANIFEST`] (root-owned, no symlink) must
/// hash to `release` ([`PinnedManifest::open`]), and its [`listed_tmpfiles`] entry, if any, must name `row`; then
/// [`check_role_tmpfiles`]. A tree with no [`RELEASE_MANIFEST`] (laid before ruling B2, or by hand) lists nothing, so
/// it passes only without the fragment. `Ok(true)` when the fragment is listed and passes, so the caller runs
/// `systemd-tmpfiles --create` on that one installed file before `systemctl start`; `Ok(false)` when the manifest lists
/// none and the tree has none (nothing to apply); otherwise a refusal.
pub(crate) fn active_role_tmpfiles(
    root: &OwnedFd,
    root_uid: u32,
    release: &ArtifactDigest,
    row: &'static RoleTmpfilesRow,
) -> Result<bool, Refusal> {
    let state = state_dir_of(root, root_uid)?;
    let releases = dir_at(&state, "releases", root_uid)?;
    let leaf = hex(&release.0);
    let shown = format!("releases/{leaf}");
    let tree = openat(&releases, leaf.as_str(), dir_flags(), Mode::empty())
        .map_err(|e| errno(&shown, e))?;
    let manifest = format!("{shown}/{RELEASE_MANIFEST}");
    let m = match fsview::open_file(&tree, RELEASE_MANIFEST) {
        Ok(fd) => {
            trust(&fd, &manifest, root_uid, FileType::RegularFile)?;
            let bytes =
                fsview::read_bounded(fd, MAX_MANIFEST_BYTES).map_err(|e| errno(&manifest, e))?;
            // SEAM-19 INV-DEP-13: the entry is read only from the bytes that hash to the active release
            Some(PinnedManifest::open(&bytes, release).map_err(|r| {
                Refusal::refused(format!(
                    "{manifest} is not the active release's pinned manifest ({}: {})",
                    r.code.as_str(),
                    r.detail
                ))
            })?)
        }
        Err(Errno::NOENT) => None,
        Err(e) => return Err(errno(&manifest, e)),
    };
    let listed = match &m {
        Some(m) => listed_tmpfiles(m)?,
        None => None,
    };
    if let Some((_, r)) = listed
        && r.unit != row.unit
    {
        return Err(Refusal::refused(format!(
            "{manifest} lists {RELEASE_ROLE_TMPFILES} for {}, not {}",
            r.unit, row.unit
        )));
    }
    check_role_tmpfiles(&tree, &shown, listed, root_uid)
}

/// InstallRelease (module doc).
pub(crate) fn install_release(
    root: &OwnedFd,
    o: &Owners,
    artifact: &ArtifactDigest,
    ports: &mut dyn InstallPorts,
) -> Result<Installed, Refusal> {
    let m = installable(root, artifact, o)?;
    let exp = expect(&m)?;
    let account = fragment_account(&m)?;
    let role_row = role_fragment_row(&m)?;
    let tmpfiles = listed_tmpfiles(&m)?;
    if tmpfiles.is_none() {
        no_unlisted_staged_tmpfiles(root, &m)?;
    }
    // step 7d: the role's files (storage's or the lb's), checked from the manifest and the staged tree before anything
    // is written
    let role_set = role_files::listed(&m)?;
    no_unlisted_staged_role_files(root, &m, role_set.is_some())?;
    if m.kind() == ArtifactKind::ThirdPartyRuntime {
        third_party_rules(root, &m, o)?;
    }
    let state = state_dir(root, o)?;
    let releases = dir_at(&state, "releases", o.root_uid)?;
    if m.kind() == ArtifactKind::NativeDependency {
        // the name and release id come only from the verified manifest, each one plain component (`expect` checked)
        let (name, rid) = (m.manifest().name.as_str(), m.manifest().release_id.as_str());
        let deps = ensure_dir(&releases, NATIVE_DEPS, o)?;
        let named = ensure_dir(&deps, name, o)?;
        let dest = Dest {
            parent: &named,
            leaf: rid,
            shown: format!("releases/{NATIVE_DEPS}/{name}/{rid}"),
        };
        // a native-dependency is never a provider or a data-service release, so `fragment_account`,
        // `role_fragment_row` and `listed_tmpfiles` have refused a fragment already
        let detail = install_tree(root, &m, &exp, &dest, o, ports)?;
        return Ok(Installed {
            detail,
            sysusers: None,
            role_sysusers: None,
            role_tmpfiles: false,
            role_files: false,
        });
    }
    let name = hex(&artifact.0);
    let dest = Dest {
        parent: &releases,
        leaf: &name,
        shown: format!("releases/{name}"),
    };
    let mut detail = install_tree(root, &m, &exp, &dest, o, ports)?;
    if let Some(a) = &account {
        check_fragment(&releases, &name, a)?;
    }
    if let Some(row) = role_row {
        check_role_fragment(&releases, &name, row)?;
    }
    // step 7c: checked here, with 7b, before the caller applies either fragment; keyed by the manifest, so an
    // installed tree carrying the fragment unlisted is refused as well
    let tree = openat(&releases, name.as_str(), dir_flags(), Mode::empty())
        .map_err(|e| errno(&dest.shown, e))?;
    let role_tmpfiles = check_role_tmpfiles(&tree, &dest.shown, tmpfiles, o.root_uid)?;
    if let Some(set) = role_set {
        // step 7d: the installed copies are the compiled bytes; then, every check above passed, the helper's own
        // compiled bytes go to their fixed destinations (the caller reloads systemd once)
        role_files::check_installed(set, &tree, &dest.shown, o.root_uid)?;
        role_files::write_destinations(set, root, o)?;
        detail.push_str(&format!(
            "; {}'s {} role files written",
            set.role,
            set.files.len()
        ));
    }
    // Rule (SEAM-19 ruling of 20 Nov 2026, nv-stx3, amendment C): a reinstalled plugin release is withdrawn no more,
    // and only once its tree verified (install_tree's Ok); a crash before this unlink leaves it withdrawn
    if m.kind() == ArtifactKind::Plugin && crate::withdraw::clear_marker(&state, o, &name)? {
        detail.push_str("; its withdrawal marker removed");
    }
    Ok(Installed {
        detail,
        sysusers: account.map(|a| a.instance),
        role_sysusers: role_row.map(|r| r.account),
        role_tmpfiles,
        role_files: role_set.is_some(),
    })
}

/// S4.28 R2b (XO q134: no operator step): `row`'s credential directory ([`InterimProviderUnit::credential_dir`],
/// always `/etc/nv-stx/providers/<instance>`), made a directory 0700 owned by `uid`:`gid` (the instance's §3.2
/// account, resolved by the caller after the account was applied). `/etc` must exist root-owned; `/etc/nv-stx` and
/// `/etc/nv-stx/providers` are created root 0755 when absent. Every component is opened beneath its parent's
/// descriptor with no symlink followed. An existing directory with that owner and mode is left alone; another owner or
/// mode is corrected through its descriptor; a symlink, file or anything else at the path refuses, and is never
/// followed or removed. Nothing inside the directory (the credential file) is opened. `Ok(None)` for a row with none.
pub(crate) fn credential_dir(
    root: &OwnedFd,
    o: &Owners,
    row: &InterimProviderUnit,
    uid: u32,
    gid: u32,
) -> Result<Option<&'static str>, Refusal> {
    let Some(path) = row.credential_dir else {
        return Ok(None);
    };
    // the compiled path is exactly the parent and the row's own instance, one plain component
    let leaf = path
        .strip_prefix(PROVIDER_CREDENTIAL_PARENT)
        .and_then(|r| r.strip_prefix('/'))
        .filter(|l| *l == row.instance && plain_component(l))
        .ok_or_else(|| {
            Refusal::refused(format!(
                "{path} is not {PROVIDER_CREDENTIAL_PARENT}/{}",
                row.instance
            ))
        })?;
    trust(root, "the root directory", o.root_uid, FileType::Directory)?;
    let etc = dir_at(root, "etc", o.root_uid)?;
    let nvstx = ensure_dir(&etc, "nv-stx", o)?;
    let providers = ensure_dir(&nvstx, "providers", o)?;
    let created = match mkdirat(&providers, leaf, Mode::from_raw_mode(0o700)) {
        Ok(()) => true,
        Err(Errno::EXIST) => false,
        Err(e) => return Err(errno(path, e)),
    };
    // SEAM-19 INV-DEP-36: a planted symlink or file in place of the directory is refused, never followed or removed
    let fd = openat(&providers, leaf, dir_flags(), Mode::empty()).map_err(|e| match e {
        Errno::NOTDIR | Errno::LOOP => Refusal::refused(format!(
            "{path} is not a directory reached without a symlink"
        )),
        e => errno(path, e),
    })?;
    let st = fstat(&fd).map_err(|e| errno(path, e))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
        return Err(Refusal::refused(format!("{path} is not a directory")));
    }
    if st.st_uid != uid || st.st_gid != gid {
        fchown(&fd, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid)))
            .map_err(|e| errno(path, e))?;
    }
    // after the chown, which may clear set-id bits: exactly rwx for the account, nothing for anyone else
    if st.st_mode & 0o7777 != 0o700 || st.st_uid != uid || st.st_gid != gid {
        fchmod(&fd, Mode::from_raw_mode(0o700)).map_err(|e| errno(path, e))?;
    }
    if created {
        fsync(&providers).map_err(|e| errno("the parent of a new directory", e))?;
    }
    Ok(Some(path))
}

/// InstallRelease's steps 3 to 6 (module doc) into `dest`.
fn install_tree(
    root: &OwnedFd,
    m: &PinnedManifest,
    exp: &Expect<'_>,
    dest: &Dest<'_>,
    o: &Owners,
    ports: &mut dyn InstallPorts,
) -> Result<String, Refusal> {
    let (parent, leaf, shown) = (dest.parent, dest.leaf, dest.shown.as_str());
    match openat(
        parent,
        leaf,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(_) => {
            // SEAM-19 INV-DEP-13: an existing release is verified and kept, never overwritten
            let differs = |e: String| {
                Refusal::refused(format!(
                    "{shown} exists and is not the verified release ({e}); it is never overwritten"
                ))
            };
            let d = openat(parent, leaf, dir_flags(), Mode::empty())
                .map_err(|e| differs(e.to_string()))?;
            verify_release(&d, exp, o).map_err(differs)?;
            return Ok(format!("{shown} is already installed"));
        }
        Err(Errno::NOENT) => {}
        Err(e) => return Err(errno("the release directory", e)),
    }
    let tmp = format!(".tmp-{leaf}");
    remove_named(parent, &tmp).map_err(|e| errno("a stale release tmp tree", e))?;
    mkdirat(parent, tmp.as_str(), Mode::from_raw_mode(0o700)).map_err(|e| errno(&tmp, e))?;
    let top =
        openat(parent, tmp.as_str(), dir_flags(), Mode::empty()).map_err(|e| errno(&tmp, e))?;
    if let Err(r) = copy_tree(root, m, exp, &top, o, ports) {
        // a refusal leaves nothing behind; a crash leaves the tmp tree, which the next run removes
        let _ = remove_named(parent, &tmp);
        return Err(r);
    }
    chown_root(&top, o, &tmp)?;
    fsync(&top).map_err(|e| errno(&tmp, e))?;
    fchmod(&top, Mode::from_raw_mode(0o755)).map_err(|e| errno(&tmp, e))?;
    ports.failpoint(Failpoint::BeforeRename);
    // SEAM-19 INV-DEP-13: the release appears whole or not at all, and never replaces another
    renameat_with(parent, tmp.as_str(), parent, leaf, RenameFlags::NOREPLACE)
        .map_err(|e| errno("the release rename", e))?;
    fsync(parent).map_err(|e| errno("the release's parent directory", e))?;
    Ok(format!("{shown} installed ({} files)", exp.files.len()))
}

/// The generation file of an installation directory: `None` when absent.
fn read_generation(dir: &OwnedFd, o: &Owners) -> Result<Option<u64>, Refusal> {
    let what = "the generation file";
    let st = match stat_beneath(dir, GENERATION) {
        Ok(st) => st,
        Err(Errno::NOENT) => return Ok(None),
        Err(e) => return Err(staged_err(what, e)),
    };
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
        || st.st_uid != o.root_uid
        || st.st_mode & 0o022 != 0
        || u64::try_from(st.st_size).map_or(true, |n| n > MAX_GENERATION_BYTES)
    {
        return Err(Refusal::refused(format!("{what} is not trusted")));
    }
    let fd = fsview::open_file(dir, GENERATION).map_err(|e| staged_err(what, e))?;
    let b = fsview::read_bounded(fd, MAX_GENERATION_BYTES).map_err(|e| errno(what, e))?;
    let text = std::str::from_utf8(&b)
        .ok()
        .and_then(|t| t.strip_suffix('\n'))
        .filter(|t| !t.is_empty() && !t.starts_with('0') && t.bytes().all(|c| c.is_ascii_digit()))
        .ok_or_else(|| Refusal::refused(format!("{what} is not one decimal generation")))?;
    let g: u64 = text
        .parse()
        .ok()
        .filter(|g| *g <= MAX_GENERATION)
        .ok_or_else(|| Refusal::refused(format!("{what} is out of range")))?;
    Ok(Some(g))
}

/// The `active` link's target text: `None` when absent; a non-symlink or another owner is refused.
fn read_link(dir: &OwnedFd, o: &Owners) -> Result<Option<String>, Refusal> {
    let fd = match openat(
        dir,
        ACTIVE,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(e) => return Err(errno("the active link", e)),
    };
    let st = fstat(&fd).map_err(|e| errno("the active link", e))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Symlink || st.st_uid != o.root_uid {
        return Err(Refusal::refused(
            "the active entry is not a root-owned symlink",
        ));
    }
    let t = readlinkat(dir, ACTIVE, Vec::new()).map_err(|e| errno("the active link", e))?;
    t.into_string()
        .map(Some)
        .map_err(|_| Refusal::refused("the active target is not UTF-8"))
}

/// The directory `name` beneath `parent`, created root 0755 when absent, opened with no symlink.
pub(crate) fn ensure_dir(parent: &OwnedFd, name: &str, o: &Owners) -> Result<OwnedFd, Refusal> {
    match mkdirat(parent, name, Mode::from_raw_mode(0o700)) {
        Ok(()) => {
            let fd =
                openat(parent, name, dir_flags(), Mode::empty()).map_err(|e| errno(name, e))?;
            chown_root(&fd, o, name)?;
            fchmod(&fd, Mode::from_raw_mode(0o755)).map_err(|e| errno(name, e))?;
            fsync(parent).map_err(|e| errno("the parent of a new directory", e))?;
        }
        Err(Errno::EXIST) => {}
        Err(e) => return Err(errno(name, e)),
    }
    // SEAM-19 INV-DEP-36: a planted symlink in place of the directory is refused, never followed
    dir_at(parent, name, o.root_uid)
}

/// `installations/<instance>/`, created 0755 when absent, opened with no symlink.
fn installation_dir(state: &OwnedFd, instance: &str, o: &Owners) -> Result<OwnedFd, Refusal> {
    let installs = dir_at(state, "installations", o.root_uid)?;
    ensure_dir(&installs, instance, o)
}

/// A native-dependency an activation binds: the pin's `name` and the verified manifest's `release_id`.
struct Bind {
    name: String,
    release_id: String,
}

/// A directory of the dependency's installed tree, opened with no symlink: absent is `DEP_DEPENDENCY_MISSING`.
fn dep_dir_at(parent: &OwnedFd, name: &str, o: &Owners, shown: &str) -> Result<OwnedFd, Refusal> {
    let fd = openat(parent, name, dir_flags(), Mode::empty()).map_err(|e| match e {
        Errno::NOENT => Refusal::coded(DEPENDENCY_MISSING, format!("{shown} is not installed")),
        Errno::NOTDIR | Errno::LOOP => Refusal::refused(format!(
            "{shown} is not a directory reached without a symlink"
        )),
        e => errno(shown, e),
    })?;
    trust(&fd, shown, o.root_uid, FileType::Directory)?;
    Ok(fd)
}

/// ActivateGeneration's step 4 (module doc): every pinned native-dependency, verified installed, before anything
/// changes.
fn native_dependencies(
    root: &OwnedFd,
    o: &Owners,
    m: &PinnedManifest,
    releases: &OwnedFd,
) -> Result<Vec<Bind>, Refusal> {
    let mut binds: Vec<Bind> = Vec::new();
    for dep in m
        .manifest()
        .dependencies
        .iter()
        .filter(|d| d.artifact_kind == ArtifactKind::NativeDependency)
    {
        let what = format!("the native dependency {}", dep.name);
        if binds.iter().any(|b| b.name == dep.name) {
            return Err(Refusal::refused(format!("{what} is pinned twice")));
        }
        let pin: ArtifactDigest = dep
            .artifact_digest
            .parse()
            .map_err(|_| Refusal::refused(format!("{what} has no artifact digest")))?;
        let staged = staged_dir(root)?;
        if matches!(
            stat_beneath(&staged, &format!("{pin}{MANIFEST_SUFFIX}")),
            Err(Errno::NOENT)
        ) {
            // joint ruling A4 (12 November 2026): a pinned dependency that is not on the card refuses the
            // activation, fail closed
            return Err(Refusal::coded(
                DEPENDENCY_MISSING,
                format!("{what}: its staged manifest {pin} is missing"),
            ));
        }
        // SEAM-19 INV-DEP-13: the dependency's manifest is the one the pin names, by hash
        let dm = pinned_any(root, &pin, o)?;
        if dm.kind() != ArtifactKind::NativeDependency || dm.manifest().name != dep.name {
            return Err(Refusal::coded(
                DIGEST_MISMATCH,
                format!(
                    "{what}: the pinned artifact is a {:?} named {}, not a native-dependency of that name",
                    dm.kind(),
                    dm.manifest().name
                ),
            ));
        }
        let exp = expect(&dm)?;
        let rid = dm.manifest().release_id.as_str();
        let shown = format!("releases/{NATIVE_DEPS}/{}/{rid}", dep.name);
        let deps = dep_dir_at(releases, NATIVE_DEPS, o, &shown)?;
        let named = dep_dir_at(&deps, &dep.name, o, &shown)?;
        let tree = dep_dir_at(&named, rid, o, &shown)?;
        // SEAM-19 INV-DEP-13: the installed tree is exactly the verified dependency, or nothing is bound
        verify_release(&tree, &exp, o).map_err(|e| {
            Refusal::coded(
                DIGEST_MISMATCH,
                format!("{shown} is not the verified dependency ({e})"),
            )
        })?;
        // SEAM-19 INV-DEP-58: a generic-host core dependent never binds a tree carrying or linking vendor-pinned code
        bind_vendor_check(m.manifest(), dm.manifest(), &tree, &shown)?;
        binds.push(Bind {
            name: dep.name.clone(),
            release_id: rid.to_owned(),
        });
    }
    Ok(binds)
}

/// Whether `dependent` is one SEAM-19 §3.28.2 step 7's vendor-pins rule covers (a core kind on `generic-host`), from
/// its own pinned manifest's kind and declared profile (absent = `bluefield`), never from a request field.
fn core_dependent(dependent: &ArtifactManifest) -> bool {
    nv_stx_package::vendor_pins_apply(
        dependent.artifact_kind,
        dependent.target.deployment_profile.unwrap_or_default(),
    )
}

/// ActivateGeneration's step 4 bind-time vendor check (module doc; SEAM-19 owner ruling, XO-approved, 12 November
/// 2026): for a [`core_dependent`], the installed tree of `dep` read with the verifier's own step-7 reader
/// ([`nv_stx_package::files_vendor_linked`]) must carry and link nothing vendor-pinned, an unreadable ELF or file
/// counting as linked; any other dependent is not checked.
fn bind_vendor_check(
    dependent: &ArtifactManifest,
    dep: &ArtifactManifest,
    tree: &OwnedFd,
    shown: &str,
) -> Result<(), Refusal> {
    if !core_dependent(dependent) {
        return Ok(());
    }
    if nv_stx_package::files_vendor_linked(dep, |p| open_installed(tree, p)) {
        return Err(Refusal::coded(
            DepCode::PrivilegeExceeded.as_str(),
            format!(
                "{shown} carries or links vendor-pinned code (SEAM-10), or a file of it cannot be read; not bound to a \
                 generic-host {} artifact",
                dependent.artifact_kind.as_str()
            ),
        ));
    }
    Ok(())
}

/// One listed file of an installed tree, for [`nv_stx_package::files_vendor_linked`]: a plain relative path opened
/// beneath `tree` with no symlink in any component, which must be a regular file (anything else fails closed).
fn open_installed(tree: &OwnedFd, rel: &str) -> std::io::Result<File> {
    if !plain_relative(rel) {
        return Err(ErrorKind::InvalidInput.into());
    }
    let fd = fsview::open_file(tree, rel)?;
    if FileType::from_raw_mode(fstat(&fd)?.st_mode) != FileType::RegularFile {
        return Err(ErrorKind::InvalidInput.into());
    }
    Ok(File::from(fd))
}

/// Whether `bind`'s link in `installations/<inst>/native-deps/` (`nd`) must be written: `false` when it already names
/// the wanted target, `true` when absent or a link to another release of the same name; anything else is refused.
fn needs_link(nd: &OwnedFd, inst: &str, bind: &Bind, o: &Owners) -> Result<bool, Refusal> {
    let name = bind.name.as_str();
    let shown = format!("installations/{inst}/{NATIVE_DEPS}/{name}");
    let tmp = format!("{name}.tmp");
    match openat(
        nd,
        tmp.as_str(),
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => {
            let st = fstat(&fd).map_err(|e| errno(&tmp, e))?;
            if FileType::from_raw_mode(st.st_mode) == FileType::Directory {
                return Err(Refusal::refused(format!(
                    "a planted {shown}.tmp directory could not be removed"
                )));
            }
        }
        Err(Errno::NOENT) => {}
        Err(e) => return Err(errno(&tmp, e)),
    }
    let fd = match openat(
        nd,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(true),
        Err(e) => return Err(errno(&shown, e)),
    };
    let st = fstat(&fd).map_err(|e| errno(&shown, e))?;
    // SEAM-19 INV-DEP-36: a planted file, directory or foreign link is refused, never followed or trusted
    if FileType::from_raw_mode(st.st_mode) != FileType::Symlink || st.st_uid != o.root_uid {
        return Err(Refusal::refused(format!(
            "{shown} exists and is not a root-owned symlink"
        )));
    }
    let t = readlinkat(nd, name, Vec::new())
        .map_err(|e| errno(&shown, e))?
        .into_string()
        .map_err(|_| Refusal::refused(format!("{shown}'s target is not UTF-8")))?;
    if t == dep_target(name, &bind.release_id) {
        return Ok(false);
    }
    let upgrade = t
        .strip_prefix(DEP_TARGET_PREFIX)
        .and_then(|r| r.strip_prefix(name))
        .and_then(|r| r.strip_prefix('/'))
        .is_some_and(plain_component);
    if !upgrade {
        return Err(Refusal::refused(format!(
            "{shown} points at {t:?}, not into the release root's {NATIVE_DEPS}/{name}/"
        )));
    }
    Ok(true)
}

/// ActivateGeneration's step 5 (module doc): which binds must be written, read before anything changes.
fn plan_binds(dir: &OwnedFd, inst: &str, binds: &[Bind], o: &Owners) -> Result<Vec<bool>, Refusal> {
    if binds.is_empty() {
        return Ok(Vec::new());
    }
    let nd = match openat(dir, NATIVE_DEPS, dir_flags(), Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(vec![true; binds.len()]),
        Err(Errno::NOTDIR | Errno::LOOP) => {
            return Err(Refusal::refused(format!(
                "installations/{inst}/{NATIVE_DEPS} is not a directory reached without a symlink"
            )));
        }
        Err(e) => return Err(errno(NATIVE_DEPS, e)),
    };
    trust(&nd, NATIVE_DEPS, o.root_uid, FileType::Directory)?;
    binds.iter().map(|b| needs_link(&nd, inst, b, o)).collect()
}

/// ActivateGeneration's step 7 (module doc): each planned bind written atomically, as `active` is.
fn write_binds(dir: &OwnedFd, binds: &[Bind], needs: &[bool], o: &Owners) -> Result<(), Refusal> {
    if !needs.iter().any(|n| *n) {
        return Ok(());
    }
    let nd = ensure_dir(dir, NATIVE_DEPS, o)?;
    for (b, _) in binds.iter().zip(needs).filter(|(_, n)| **n) {
        let tmp = format!("{}.tmp", b.name);
        match unlinkat(&nd, tmp.as_str(), AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(e) => {
                return Err(Refusal::refused(format!(
                    "a planted {tmp} could not be removed ({e})"
                )));
            }
        }
        symlinkat(
            dep_target(&b.name, &b.release_id).as_str(),
            &nd,
            tmp.as_str(),
        )
        .map_err(|e| errno(&tmp, e))?;
        renameat(&nd, tmp.as_str(), &nd, b.name.as_str())
            .map_err(|e| errno("a native-dependency link rename", e))?;
    }
    fsync(&nd).map_err(|e| errno("installations/<instance>/native-deps/", e))
}

/// ActivateGeneration (module doc).
pub(crate) fn activate_generation(
    root: &OwnedFd,
    o: &Owners,
    instance: HostedInstance,
    artifact: &ArtifactDigest,
    expected: u64,
    ports: &mut dyn InstallPorts,
) -> Result<String, Refusal> {
    let inst = instance.as_str();
    let Some(entrypoint) = interim_provider_entrypoint(inst) else {
        return Err(Refusal::refused(format!(
            "{inst} has no entrypoint in the compiled table"
        )));
    };
    let next = expected
        .checked_add(1)
        .filter(|n| *n <= MAX_GENERATION)
        .ok_or_else(|| Refusal::refused("the next generation is larger than 2^53 - 1"))?;
    let m = pinned(root, artifact, o)?;
    // SEAM-16 INV-EXT-01: an installation is a provider process; a plugin release (a sandboxed worker) never becomes one
    if m.kind() != ArtifactKind::Provider
        || !matches!(
            m.manifest().execution_class,
            ExecutionClass::ProductServiceProvider
                | ExecutionClass::AuthProvider
                | ExecutionClass::IntegrationAdapter
                | ExecutionClass::DataPathProvider
        )
    {
        return Err(Refusal::refused(format!(
            "a {:?} {:?} release is not activated as installation {inst} (provider kind and class only)",
            m.kind(),
            m.manifest().execution_class
        )));
    }
    let bin = format!("bin/{entrypoint}");
    // the reader admits only releases/<d>/bin/<entrypoint> as a regular file: the manifest must carry it as code
    if !m
        .files()
        .iter()
        .any(|f| f.path == bin && f.mode == FileMode::Executable)
        || !m.entrypoints().iter().any(|e| e.path == bin)
    {
        return Err(Refusal::refused(format!(
            "the release has no 0555 entrypoint {bin} for {inst}"
        )));
    }
    let exp = expect(&m)?;
    let name = hex(&artifact.0);
    let state = state_dir(root, o)?;
    let releases = dir_at(&state, "releases", o.root_uid)?;
    let rel =
        openat(&releases, name.as_str(), dir_flags(), Mode::empty()).map_err(|e| match e {
            Errno::NOENT => Refusal::refused(format!("releases/{name} is not installed")),
            e => Refusal::refused(format!("releases/{name} is not a directory ({e})")),
        })?;
    verify_release(&rel, &exp, o).map_err(|e| {
        Refusal::refused(format!("releases/{name} is not the verified release ({e})"))
    })?;
    // joint ruling A4 (12 November 2026): every pinned native-dependency is verified installed before anything
    // changes, or none is bound
    let binds = native_dependencies(root, o, &m, &releases)?;
    let dir = installation_dir(&state, inst, o)?;
    let current = read_generation(&dir, o)?;
    let link = read_link(&dir, o)?;
    let needs = plan_binds(&dir, inst, &binds, o)?;
    let target = format!("../../releases/{name}");
    match (current, link.as_deref()) {
        (Some(g), Some(t)) if g == next && t == target => {
            // a bind removed or left older since this generation was activated is put back; none is normally
            write_binds(&dir, &binds, &needs, o)?;
            return Ok(format!(
                "{inst} generation {next} is already active at release {name}"
            ));
        }
        // Q3: a link with no generation file is refused, except the state a crashed first activation leaves
        (None, Some(t)) if !(expected == 0 && t == target) => {
            return Err(Refusal::refused(format!(
                "installations/{inst}/active exists without its generation file"
            )));
        }
        (Some(_), None) => {
            return Err(Refusal::refused(format!(
                "installations/{inst}/generation exists without its active link"
            )));
        }
        _ => {}
    }
    let cur = current.unwrap_or(0);
    // SEAM-19 INV-DEP-42: the expected generation is compared before anything changes
    if cur != expected {
        return Err(Refusal::coded(
            GENERATION_CONFLICT,
            format!("expected generation {expected}, but {inst} is at generation {cur}"),
        ));
    }
    // the dependency links first: a refusal or crash before the switch leaves `active` and `generation` as they were
    write_binds(&dir, &binds, &needs, o)?;
    match unlinkat(&dir, ACTIVE_TMP, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => {}
        Err(e) => {
            return Err(Refusal::refused(format!(
                "a planted {ACTIVE_TMP} could not be removed ({e})"
            )));
        }
    }
    symlinkat(target.as_str(), &dir, ACTIVE_TMP).map_err(|e| errno(ACTIVE_TMP, e))?;
    ports.failpoint(Failpoint::AfterTmpLink);
    renameat(&dir, ACTIVE_TMP, &dir, ACTIVE).map_err(|e| errno("the active rename", e))?;
    ports.failpoint(Failpoint::AfterLinkRename);
    fsync(&dir).map_err(|e| errno("the installation directory", e))?;
    ports.failpoint(Failpoint::BeforeGeneration);
    // SEAM-19 INV-DEP-42: the generation follows the durable link, so a crash between them is finished by a re-run
    queue::write_atomic(
        &dir,
        GENERATION,
        format!("{next}\n").as_bytes(),
        0o444,
        None,
    )?;
    Ok(format!("{inst} generation {next} active at release {name}"))
}

/// The directory `roles/<role>/` beneath the state directory, `roles/` and `<role>/` created root 0755 when absent,
/// each opened with no symlink.
fn role_dir(state: &OwnedFd, role: &str, o: &Owners) -> Result<OwnedFd, Refusal> {
    let roles = ensure_dir(state, ROLES, o)?;
    ensure_dir(&roles, role, o)
}

/// The role's `roles/<role>/generation` (absent = `None`), read by the activation's own reader: a role start compares
/// it with the `active` record its `journal_seq` names (ruling 2, C3). A missing `roles/` or `roles/<role>/` is
/// refused: the role was never activated.
pub(crate) fn role_generation(
    root: &OwnedFd,
    o: &Owners,
    role: &str,
) -> Result<Option<u64>, Refusal> {
    let state = state_dir(root, o)?;
    let roles = dir_at(&state, ROLES, o.root_uid)?;
    let dir = dir_at(&roles, role, o.root_uid)?;
    read_generation(&dir, o)
}

/// (TPR first install) The data directory of each TiKV and PD member unit, relative to `/` (SEAM-19 §3.9 `tikv/ pd/`,
/// the tmpfiles fragment's `nvstx-tikv` 0700 directories): the first activation of the member's role (expected
/// generation 0) refuses unless it is empty or absent ([`data_dir_empty`]).
const FIRST_INSTALL_DATA_DIRS: [(&str, &str); 2] = [
    ("nv-stx-tikv.service", "var/lib/nv-stx/tikv"),
    ("nv-stx-pd.service", "var/lib/nv-stx/pd"),
];

/// The [`FIRST_INSTALL_DATA_DIRS`] entry of `row`'s unit, or `None` for every other role.
fn first_install_data_dir(row: &RoleUnit) -> Option<&'static str> {
    FIRST_INSTALL_DATA_DIRS
        .iter()
        .find(|(unit, _)| *unit == row.unit)
        .map(|&(_, dir)| dir)
}

/// The fail-closed data guard of a member's first activation: `rel` beneath `root` (the helper's root descriptor),
/// opened with no symlink in any component, is absent or an empty directory. A non-empty directory, a symlink, a file
/// or an unreadable path refuses `DEP_HELPER_REFUSED`, before anything changes.
fn data_dir_empty(root: &OwnedFd, rel: &str, role: &str) -> Result<(), Refusal> {
    let shown = format!("/{rel}");
    let dir = match fsview::open_dir(root, rel) {
        Ok(d) => d,
        Err(Errno::NOENT) => return Ok(()),
        Err(e) => {
            return Err(Refusal::refused(format!(
                "{shown} is not a directory reached with no symlink ({e}), so the first activation of role {role} is refused"
            )));
        }
    };
    for entry in Dir::read_from(&dir).map_err(|e| errno(&shown, e))? {
        let entry = entry.map_err(|e| errno(&shown, e))?;
        let name = entry.file_name();
        if name != c"." && name != c".." {
            tracing::error!(
                svc = "agent",
                instance = "nv-stx-helper",
                origin = "core",
                role = role,
                f.path = shown.as_str(),
                "drain-queue: the first activation of a metadata member found data it did not write; refused"
            );
            return Err(Refusal::refused(format!(
                "{shown} is not empty: the first activation (expected generation 0) of role {role} never adopts existing data"
            )));
        }
    }
    Ok(())
}

/// Whether this node may run the role of `row`: its unit's account (`row.account`, `nvstx-kms` for kms) is an entry of
/// `/etc/passwd`, read beneath `root` (the helper's root descriptor, which tests point at a temporary root) with the
/// trust checks of the agent's own account read. An untrusted, unreadable or malformed file refuses: fail closed.
///
/// This is the same signal the agent's `service_admission.rs` uses to bind its socket (`UnitSource::any_installed`
/// over `UnitSource::Passwd(PASSWD)`: a supervised unit's account is installed), the only role signal on main.
/// **Interim:** it says the role's package (its sysusers fragment) is installed, not that an operator designated this
/// node a KMS card. The `0x8080` `RoleDesiredState` record has no reader yet; slice (b2) replaces this check with it.
pub(crate) fn role_eligible(root: &OwnedFd, o: &Owners, row: &RoleUnit) -> Result<(), Refusal> {
    let entries = crate::unit_control::passwd_entries(root, o.root_uid)?;
    if !entries.iter().any(|e| e.name == row.account) {
        return Err(Refusal::refused(format!(
            "this node is not a {} card: the {} account of {} is not in /etc/passwd, so role {} is not activated here",
            row.role, row.account, row.unit, row.role
        )));
    }
    Ok(())
}

/// `ActivateGeneration` of a role (module doc, "ActivateGeneration of a role"): `row` is the compiled role-unit row,
/// `expected` the request's expected current generation, `next` the generation of the `activating` record the
/// caller found at the request's `journal_seq`, and `standing_g1` the release of the role's standing `active` record
/// when that record is generation 1 (the module doc's adopted link; read only for a row with `adopts_link`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn activate_role(
    root: &OwnedFd,
    o: &Owners,
    row: &RoleUnit,
    artifact: &ArtifactDigest,
    expected: u64,
    next: u64,
    standing_g1: Option<&ArtifactDigest>,
    ports: &mut dyn InstallPorts,
) -> Result<String, Refusal> {
    let role = row.role;
    // ruling 3: role eligibility is checked at activation, never at install; an ineligible node changes nothing
    role_eligible(root, o, row)?;
    // the co-owners' Q2 lift: a generation not greater than the current one is a rollback, refused before anything
    if next <= expected || next > MAX_GENERATION {
        return Err(Refusal::coded(
            GENERATION_CONFLICT,
            format!(
                "generation {next} is not greater than the expected current generation {expected} of role {role}: a rollback is refused"
            ),
        ));
    }
    let m = pinned_any(root, artifact, o)?;
    // SEAM-19 INV-DEP-20: a role's release is its own kind and class (kms-service for kms), never core or a provider
    if m.kind() != row.kind || m.manifest().execution_class != row.class {
        return Err(Refusal::refused(format!(
            "a {:?} {:?} release is not activated as role {role} ({:?} {:?} only)",
            m.kind(),
            m.manifest().execution_class,
            row.kind,
            row.class
        )));
    }
    // Q-b: the manifest is checked at activation, not at each start: it must list the role's unit
    if !m.manifest().units.iter().any(|u| u.unit == row.unit) {
        return Err(Refusal::refused(format!(
            "the release manifest lists no unit {}, so it is not activated as role {role}",
            row.unit
        )));
    }
    let bin = format!("bin/{}", row.entrypoint);
    // the role reader admits only releases/<d>/bin/<entrypoint> as a regular file: the manifest must carry it as code
    if !m
        .files()
        .iter()
        .any(|f| f.path == bin && f.mode == FileMode::Executable)
        || !m.entrypoints().iter().any(|e| e.path == bin)
    {
        return Err(Refusal::refused(format!(
            "the release has no 0555 entrypoint {bin} for role {role}"
        )));
    }
    // a role has no native-dependency bind location (SEAM-19 §3.9): a release pinning one is refused, never half-bound.
    // The storage role alone may pin one (the SEAM-19 owner's ruling P2 of 23 November 2026, CP-012 PR 3: the CP-012
    // EC library its release carries): verified installed exactly as an installation's step 4 before anything changes,
    // never bound; nv-stx-agent renders the library into storage's configuration from this same pin
    let pinned = m
        .manifest()
        .dependencies
        .iter()
        .find(|d| d.artifact_kind == ArtifactKind::NativeDependency);
    if let Some(dep) = pinned
        && role != STORAGE_ROLE
    {
        return Err(Refusal::refused(format!(
            "the release pins the native dependency {}, which a role cannot bind",
            dep.name
        )));
    }
    let exp = expect(&m)?;
    let name = hex(&artifact.0);
    let state = state_dir(root, o)?;
    let releases = dir_at(&state, "releases", o.root_uid)?;
    if pinned.is_some() {
        // a pinned dependency missing, unverified or mismatched refuses the activation (step 4's codes); nothing is bound
        native_dependencies(root, o, &m, &releases)?;
    }
    let rel =
        openat(&releases, name.as_str(), dir_flags(), Mode::empty()).map_err(|e| match e {
            Errno::NOENT => Refusal::refused(format!("releases/{name} is not installed")),
            e => Refusal::refused(format!("releases/{name} is not a directory ({e})")),
        })?;
    verify_release(&rel, &exp, o).map_err(|e| {
        Refusal::refused(format!("releases/{name} is not the verified release ({e})"))
    })?;
    let dir = role_dir(&state, role, o)?;
    let current = read_generation(&dir, o)?;
    let link = read_link(&dir, o)?;
    let target = format!("../../releases/{name}");
    // SEAM-19 INV-DEP-42: the adopted link (module doc; storage and lb): no generation file, the expected generation 1,
    // a standing generation-1 active record, and the link naming exactly that record's release (the first activation)
    // or this request's release, the latest activating record's (that activation interrupted between the link's
    // rename and the generation write: this re-run finishes it); read as generation 1. Any other link is refused
    let adopted = row.adopts_link
        && expected == 1
        && current.is_none()
        && standing_g1.is_some_and(|a| {
            let names = |d: &ArtifactDigest| {
                link.as_deref() == Some(format!("../../releases/{}", hex(&d.0)).as_str())
            };
            names(a) || names(artifact)
        });
    match (current, link.as_deref()) {
        (Some(g), Some(t)) if g == next && t == target => {
            return Ok(format!(
                "role {role} generation {next} is already active at release {name}"
            ));
        }
        // as an installation's Q3: a link with no generation file is refused, except a crashed first activation's and
        // the adopted link's
        (None, Some(t)) if !(expected == 0 && t == target) && !adopted => {
            return Err(Refusal::refused(format!(
                "roles/{role}/active exists without its generation file"
            )));
        }
        (Some(_), None) => {
            return Err(Refusal::refused(format!(
                "roles/{role}/generation exists without its active link"
            )));
        }
        _ => {}
    }
    let cur = current.unwrap_or(if adopted { 1 } else { 0 });
    // SEAM-19 INV-DEP-42: the expected generation is compared before anything changes
    if cur != expected {
        return Err(Refusal::coded(
            GENERATION_CONFLICT,
            format!("expected generation {expected}, but role {role} is at generation {cur}"),
        ));
    }
    // TPR first install: a member's first activation never adopts data it did not write (a hand-laid or foreign
    // member's), checked before anything changes; a later generation is a roll of this member's own data
    if expected == 0
        && let Some(data) = first_install_data_dir(row)
    {
        data_dir_empty(root, data, role)?;
    }
    // ruling 2, C3: the link first, through a temporary name, the directory synced before and after the rename (a
    // symlink has no data of its own to sync)
    match unlinkat(&dir, ACTIVE_TMP, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => {}
        Err(e) => {
            return Err(Refusal::refused(format!(
                "a planted {ACTIVE_TMP} could not be removed ({e})"
            )));
        }
    }
    symlinkat(target.as_str(), &dir, ACTIVE_TMP).map_err(|e| errno(ACTIVE_TMP, e))?;
    fsync(&dir).map_err(|e| errno("the role directory", e))?;
    ports.failpoint(Failpoint::AfterTmpLink);
    renameat(&dir, ACTIVE_TMP, &dir, ACTIVE).map_err(|e| errno("the active rename", e))?;
    ports.failpoint(Failpoint::AfterLinkRename);
    fsync(&dir).map_err(|e| errno("the role directory", e))?;
    ports.failpoint(Failpoint::BeforeGeneration);
    // SEAM-19 INV-DEP-42: then the generation (temporary file, fsync, rename, directory fsync); a crash between leaves
    // the link at the new release and the generation at `expected`, which a re-run finishes and the agent's start
    // reconciles fail-closed until then (ruling 2, C2)
    queue::write_atomic(
        &dir,
        GENERATION,
        format!("{next}\n").as_bytes(),
        0o444,
        None,
    )?;
    Ok(format!(
        "role {role} generation {next} active at release {name}"
    ))
}

#[cfg(test)]
#[path = "install_tests.rs"]
pub(crate) mod tests;

#[cfg(test)]
#[path = "install_role_tests.rs"]
mod role_tests;
