//! A provider release's own service account (S2.2 task 5d-b, option (b); nv-stx4's six conditions and additions and
//! the XO's conditions of 11 November 2026). A provider release is third-party input that makes root create an
//! account, so its `sysusers.d` fragment is validated closed before `ActivateGeneration` hands it to
//! `systemd-sysusers`, and a refusal comes before the tool runs: nothing is created.
//!
//! **Where the fragment comes from.** Only from the generation's release tree, after `verify_release` has checked
//! every listed file's owner, mode, size and SHA-256: never a request-named path. The manifest declares the account
//! in its signed `files[]` (the smallest form; the manifest core has no account field): a provider release that
//! carries an account lists exactly one entry below [`FRAGMENT_DIR`], `sysusers.d/<account>.conf`, mode 0444, and
//! `<account>` must equal the account the instance has (today the compiled
//! `nv_stx_config::bootstrap::INTERIM_PROVIDER_SERVICE_ACCOUNTS`, `nvstx-cp023` for cp-023, with a same-name group).
//! A release with no entry below `sysusers.d/` creates no account (interim: the card harness creates `nvstx-cp023`
//! until the provider packer ships the fragment), and `UnitControl`'s `Start` still needs the account to exist.
//!
//! **The grammar** ([`parse`]), separate from and stricter than the core's `core_layout::parse_sysusers`: ASCII
//! printable text, tabs and newlines only, and no `%`, `\`, `"`, `'` or `` ` `` anywhere (no specifier, escape or
//! quoting in any field, comments included); blank and `#` lines skipped; exactly one other line, which is
//! `u <name> - - <home> <shell>` with exactly six fields:
//! - `name` equal to the declared account. A §3.4 reserved core name (`nvstx-agent`, `-verifier`, `-kms`, `-lb`,
//!   `-storage`, `-console`, `-helper`, present or not), an `AGENT_GROUPS` name or `root` is `reserved_name`; any
//!   other name is `foreign_name`;
//! - the id `-` only: `0` anywhere in it is `uid_zero`, any other fixed UID/GID is `fixed_id` (no reserved range);
//! - GECOS `-` only;
//! - home `-`, `/nonexistent`, or the release directory `/var/lib/nv-stx/releases/<hex>` or a plain path below it;
//! - shell `/usr/sbin/nologin` or `/sbin/nologin`.
//!
//! `g`, `m` and `r` lines are refused (`group_line`, `extra_group`, `range`): the account's only group is the `u`
//! line's own same-name group. A second `u` line is `second_user`.
//!
//! **Apply** ([`apply`]): the fragment is read beneath the verified release directory's descriptor, its bytes hashed
//! against the manifest entry again (the validated bytes are the signed bytes), parsed, the existing `/etc/passwd`
//! and `/etc/group` checked (an existing entry of that name must be a usable service account: uid and gids not 0),
//! then `systemd-sysusers <that same file>` runs with a fixed two-word argv ([`fragment_path`]), so there is no
//! window between the check and the apply other than the root-owned 0444 file in a root-owned 0755 tree. Afterwards
//! the account must be usable, the check `UnitControl`'s `Start` makes. `ActivateGeneration` calls this before it
//! moves the `active` link, so the account exists before the unit's first `Start`; a re-activation of the active
//! generation returns before it (a no-op). No helper verb removes an account: the argv has no `--remove`, and
//! removing or replacing a release keeps it.

use nv_stx_config::bootstrap::interim_provider_service_account;
use nv_stx_config::core_layout::{AGENT_ACCOUNT, AGENT_GROUPS, ROOT_ACCOUNT};
use nv_stx_package::digest::hex;
use nv_stx_package::manifest::{FileEntry, FileMode};
use nv_stx_package::{ArtifactDigest, sha256};
use std::os::fd::OwnedFd;

use crate::accounts::{self, NOLOGIN_SHELLS};
use crate::fsview::{self, Kind};
use crate::install::Owners;
use crate::prepare::ChildStatus;
use crate::queue::{Refusal, errno};
use crate::release::CARD_STATE;
use crate::unit_control::{self, Call, Systemctl};

/// The directory of a release's account fragment, relative to the release root.
pub(crate) const FRAGMENT_DIR: &str = "sysusers.d";

/// The largest provider fragment.
pub(crate) const MAX_PROVIDER_FRAGMENT_BYTES: u64 = 4 << 10;

/// The §3.4 core account names a provider fragment may never name, whether or not they exist on the card.
pub(crate) const RESERVED_CORE_NAMES: [&str; 7] = [
    AGENT_ACCOUNT,
    "nvstx-verifier",
    "nvstx-kms",
    "nvstx-lb",
    "nvstx-storage",
    "nvstx-console",
    "nvstx-helper",
];

/// The shells a provider account may have.
pub(crate) const PROVIDER_SHELLS: [&str; 2] = ["/usr/sbin/nologin", "/sbin/nologin"];

/// The characters refused anywhere in a fragment: sysusers specifiers, escapes and quotes.
const REFUSED_BYTES: &[u8; 5] = b"%\\\"'`";

/// The fragment of `account`, relative to its release root.
pub(crate) fn fragment_rel(account: &str) -> String {
    format!("{FRAGMENT_DIR}/{account}.conf")
}

/// `/var/lib/nv-stx/releases/<hex>`, the release directory as the card names it.
pub(crate) fn release_dir(release: &ArtifactDigest) -> String {
    format!("/{}/releases/{}", CARD_STATE.join("/"), hex(&release.0))
}

/// The absolute path `systemd-sysusers` is given: the release-tree file [`apply`] validated.
pub(crate) fn fragment_path(release: &ArtifactDigest, account: &str) -> String {
    format!("{}/{}", release_dir(release), fragment_rel(account))
}

/// Why a fragment was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rule {
    /// Too large, not ASCII, or a control character other than tab and newline.
    Encoding,
    /// A `%`, `\`, quote or backquote.
    Specifier,
    /// A line type other than `u`, `g`, `m` or `r`.
    LineType,
    /// A `g` line.
    GroupLine,
    /// An `m` line.
    ExtraGroup,
    /// An `r` line.
    Range,
    /// A second `u` line.
    SecondUser,
    /// No `u` line.
    UserMissing,
    /// Not exactly six fields.
    Fields,
    /// A reserved core name, an agent group or root.
    ReservedName,
    /// Any name other than the declared account.
    ForeignName,
    /// uid or gid 0.
    UidZero,
    /// Any other fixed uid or gid.
    FixedId,
    /// A GECOS other than `-`.
    Gecos,
    /// A home outside `-`, `/nonexistent` and the release tree.
    Home,
    /// A shell other than nologin.
    Shell,
}

impl Rule {
    /// The rule's name in a refusal.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Encoding => "encoding",
            Self::Specifier => "specifier",
            Self::LineType => "line_type",
            Self::GroupLine => "group_line",
            Self::ExtraGroup => "extra_group",
            Self::Range => "range",
            Self::SecondUser => "second_user",
            Self::UserMissing => "user_missing",
            Self::Fields => "fields",
            Self::ReservedName => "reserved_name",
            Self::ForeignName => "foreign_name",
            Self::UidZero => "uid_zero",
            Self::FixedId => "fixed_id",
            Self::Gecos => "gecos",
            Self::Home => "home",
            Self::Shell => "shell",
        }
    }
}

/// A refused fragment: the rule and its 1-based line (0 for the whole file).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FragmentError {
    pub(crate) line: usize,
    pub(crate) rule: Rule,
}

fn reserved(name: &str) -> bool {
    name == ROOT_ACCOUNT || RESERVED_CORE_NAMES.contains(&name) || AGENT_GROUPS.contains(&name)
}

/// A plain path component: not empty, `.` or `..`, only `[A-Za-z0-9._-]`.
fn plain_component(c: &str) -> bool {
    !c.is_empty()
        && c != "."
        && c != ".."
        && c.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn home_ok(home: &str, release_dir: &str) -> bool {
    if home == "-" || home == "/nonexistent" || home == release_dir {
        return true;
    }
    home.strip_prefix(release_dir)
        .and_then(|rest| rest.strip_prefix('/'))
        .is_some_and(|rest| rest.split('/').all(plain_component))
}

/// Parses a provider fragment for `account` (module doc, "The grammar"); `release_dir` is the release directory as
/// the card names it ([`release_dir`]).
///
/// # Errors
/// The first rule the fragment breaks.
pub(crate) fn parse(bytes: &[u8], account: &str, release_dir: &str) -> Result<(), FragmentError> {
    let whole = |rule| FragmentError { line: 0, rule };
    if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_PROVIDER_FRAGMENT_BYTES) {
        return Err(whole(Rule::Encoding));
    }
    // SEAM-19 INV-DEP-34: no specifier, escape or quote anywhere, so sysusers reads exactly the plain text checked here
    if let Some(i) = bytes.iter().position(|b| REFUSED_BYTES.contains(b)) {
        let line = bytes
            .get(..i)
            .map_or(0, |p| p.iter().filter(|b| **b == b'\n').count())
            + 1;
        return Err(FragmentError {
            line,
            rule: Rule::Specifier,
        });
    }
    if bytes
        .iter()
        .any(|b| !(b.is_ascii_graphic() || matches!(b, b' ' | b'\t' | b'\n')))
    {
        return Err(whole(Rule::Encoding));
    }
    // the declared account itself must be in the provider namespace and not reserved
    if !account.starts_with("nvstx-") || reserved(account) {
        return Err(whole(Rule::ForeignName));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| whole(Rule::Encoding))?;
    let mut user = false;
    for (n, raw) in text.split('\n').enumerate() {
        let line = n + 1;
        let at = |rule| FragmentError { line, rule };
        let l = raw.trim_matches(|c| c == ' ' || c == '\t');
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = l.split_ascii_whitespace().collect();
        match fields.first().copied() {
            Some("u") => {}
            Some("g") => return Err(at(Rule::GroupLine)),
            Some("m") => return Err(at(Rule::ExtraGroup)),
            Some("r") => return Err(at(Rule::Range)),
            _ => return Err(at(Rule::LineType)),
        }
        if user {
            return Err(at(Rule::SecondUser));
        }
        user = true;
        let [_, name, id, gecos, home, shell] = fields[..] else {
            return Err(at(Rule::Fields));
        };
        if name != account {
            return Err(at(if reserved(name) {
                Rule::ReservedName
            } else {
                Rule::ForeignName
            }));
        }
        if id != "-" {
            return Err(at(if id.split(':').any(|p| p == "0") {
                Rule::UidZero
            } else {
                Rule::FixedId
            }));
        }
        if gecos != "-" {
            return Err(at(Rule::Gecos));
        }
        if !home_ok(home, release_dir) {
            return Err(at(Rule::Home));
        }
        if !PROVIDER_SHELLS.contains(&shell) {
            return Err(at(Rule::Shell));
        }
    }
    if user {
        Ok(())
    } else {
        Err(whole(Rule::UserMissing))
    }
}

/// The one `files[]` entry below `sysusers.d/`, if any: a second one, another name than `account`'s fragment, or an
/// executable mode is refused.
pub(crate) fn declared<'m>(
    files: &'m [FileEntry],
    instance: &str,
) -> Result<Option<(&'m FileEntry, &'static str)>, Refusal> {
    let prefix = format!("{FRAGMENT_DIR}/");
    let mut found = files.iter().filter(|f| f.path.starts_with(&prefix));
    let Some(f) = found.next() else {
        return Ok(None);
    };
    if found.next().is_some() {
        return Err(Refusal::refused(format!(
            "the release lists more than one {prefix} fragment"
        )));
    }
    // SEAM-19 INV-DEP-34: the account comes from the compiled table keyed on the instance, never from the release alone
    let Some((user, group)) = interim_provider_service_account(instance) else {
        return Err(Refusal::refused(format!(
            "provider instance {instance} has no service account in the compiled table"
        )));
    };
    if user != group {
        return Err(Refusal::refused(format!(
            "{instance}'s account {user} does not own its group {group}"
        )));
    }
    if f.path != fragment_rel(user) {
        return Err(Refusal::refused(format!(
            "the release declares account fragment {} but {instance}'s account is {user}",
            f.path
        )));
    }
    if f.mode != FileMode::ReadOnly {
        return Err(Refusal::refused(format!("{} is not mode 0444", f.path)));
    }
    Ok(Some((f, user)))
}

/// Validates the release's account fragment and applies it with `systemd-sysusers` (module doc, "Apply"). `rel` is the
/// release directory's descriptor, already verified against the manifest. Returns the account applied, or `None` for a
/// release that declares none.
pub(crate) fn apply(
    root: &OwnedFd,
    o: &Owners,
    rel: &OwnedFd,
    files: &[FileEntry],
    instance: &str,
    release: &ArtifactDigest,
    sys: &mut dyn Systemctl,
) -> Result<Option<&'static str>, Refusal> {
    let Some((entry, account)) = declared(files, instance)? else {
        return Ok(None);
    };
    let path = fragment_rel(account);
    let fd = fsview::open_file(rel, &path).map_err(|e| errno(&path, e))?;
    let m = fsview::meta(&fd).map_err(|e| errno(&path, e))?;
    if m.kind != Kind::Regular
        || m.uid != o.root_uid
        || m.group_writable()
        || m.other_writable()
        || m.size > MAX_PROVIDER_FRAGMENT_BYTES
    {
        return Err(Refusal::refused(format!("{path} is not trusted")));
    }
    let bytes =
        fsview::read_bounded(fd, MAX_PROVIDER_FRAGMENT_BYTES).map_err(|e| errno(&path, e))?;
    // SEAM-19 INV-DEP-13: the bytes checked are the signed bytes
    if u64::try_from(bytes.len()).ok() != Some(entry.size) || hex(&sha256(&bytes)) != entry.sha256 {
        return Err(Refusal::refused(format!(
            "{path} is not the file the manifest lists"
        )));
    }
    parse(&bytes, account, &release_dir(release)).map_err(|e| {
        tracing::warn!(
            svc = "agent",
            instance = "nv-stx-helper",
            origin = "core",
            f.instance = instance,
            f.rule = e.rule.name(),
            f.line = e.line,
            "activate: provider account fragment refused"
        );
        Refusal::refused(format!(
            "{path} line {}: {} (the provider account fragment is refused; nothing was created)",
            e.line,
            e.rule.name()
        ))
    })?;
    let usable = |what: &str| -> Result<bool, Refusal> {
        let (passwd, group) = unit_control::account_files(root, o.root_uid)?;
        let exists =
            passwd.iter().any(|p| p.name == account) || group.iter().any(|g| g.name == account);
        if !exists {
            return Ok(false);
        }
        let shell_ok = passwd
            .iter()
            .filter(|p| p.name == account)
            .all(|p| NOLOGIN_SHELLS.contains(&p.shell.as_str()));
        let broken = match accounts::service_account(&passwd, &group, account, account) {
            Err(e) => Some(e.rule),
            Ok(_) if !shell_ok => Some("service_user_shell"),
            Ok(_) => None,
        };
        match broken {
            Some(rule) => Err(Refusal::refused(format!(
                "{what} account {account} is not this provider's account: {rule}"
            ))),
            None => Ok(true),
        }
    };
    // an existing user or group of that name must already be this provider's account (uid and gids not 0, nologin)
    let existed = usable("the existing")?;
    let call = Call::Sysusers {
        release: *release,
        account,
    };
    match sys.run(call)? {
        ChildStatus::Exited(0) => {}
        other => {
            return Err(Refusal::transient(format!(
                "systemd-sysusers {} ended {other:?}",
                fragment_path(release, account)
            )));
        }
    }
    // the check UnitControl's Start makes, now: the account exists and is usable
    if !usable("the created")? {
        return Err(Refusal::refused(format!(
            "systemd-sysusers exited 0 but {account} is not in /etc/passwd and /etc/group"
        )));
    }
    tracing::info!(
        svc = "agent",
        instance = "nv-stx-helper",
        origin = "core",
        f.instance = instance,
        f.account = account,
        f.existed = existed,
        "activate: provider account applied"
    );
    Ok(Some(account))
}

#[cfg(test)]
#[path = "provider_account_tests.rs"]
mod tests;
