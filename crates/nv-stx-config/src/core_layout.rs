//! The core-only package's `sysusers.d` and `tmpfiles.d` fragments, as `nv-stx-helper prepare` must read them
//! (SEAM-19 §3.4, §3.6 "`prepare` rules", §3.9, §3.16).
//!
//! `prepare` runs as root, so it checks both fragments before handing them to `systemd-sysusers` and
//! `systemd-tmpfiles`. This module is the grammar half of that check: two pure parsers of a strict subset of each
//! format, plus the compile-time paths `prepare` uses. It reads no file, no environment variable and no clock. The
//! helper reads the bytes (after its own trust checks) and calls [`parse_tmpfiles`] and [`parse_sysusers`].
//!
//! Anything outside the subset is refused with a [`FragmentError`] naming the 1-based line and the [`FragmentRule`]
//! it broke. The error never echoes the line's text, so a refusal can be logged as it is.
//!
//! The `tmpfiles.d` subset is `d` lines only, each with exactly six fields: an absolute normalised path under one of
//! [`ALLOWED_ROOTS`], listed at most once, a four-digit octal mode without setuid, setgid or sticky bits, an owner and
//! group from {`root`, `nvstx-agent`} and age `-`. A root-owned path under a listed path the agent owns is refused,
//! so a root-owned directory never sits under one another uid can rename.
//!
//! The `sysusers.d` subset is `g`, `u` and `m` lines for the five §3.4 names, every id field `-`. The one `u` line
//! is `nvstx-agent`, with home [`AGENT_HOME`] and shell `-`; its GECOS may be a quoted string. A `g` line names one
//! of [`AGENT_GROUPS`] (or the agent's own group), and an `m` line adds `nvstx-agent` to one of [`AGENT_GROUPS`].
//!
//! A provider release's own `sysusers.d` fragment ([`RELEASE_SYSUSERS`], §3.4 "every other account comes with the
//! release that uses it") has a narrower subset, [`parse_release_sysusers`]: one `u` line for the account the caller
//! derived from the verified manifest, `m` lines of that account into the groups the caller allows, nothing else.
//!
//! A data-service role release's fragment ([`RELEASE_ROLE_SYSUSERS`]) has the same subset for the account of its
//! [`ROLE_ACCOUNTS`] row, plus `g` lines for exactly the groups that row lets it create: [`parse_role_sysusers`].
//!
//! The same release's `tmpfiles.d` fragment ([`RELEASE_ROLE_TMPFILES`]) is held to its [`ROLE_TMPFILES`] row by
//! [`parse_role_tmpfiles`]: first the generic rules (`d`, `D`, `f` and `z` lines only, `D` only under `/run/nv-stx/`,
//! a canonical path, no setuid, sticky or world-write bit, age `-`, no modifier and no argument), then every line must
//! equal a line of the role's compiled row in type, path, mode, user and group, and the fragment must carry every line
//! of the row, so the shipped fragment and the compiled table cannot drift apart.

use std::collections::BTreeSet;
use std::fmt;

/// The core `sysusers.d` fragment, as installed by the core-only package (SEAM-19 §3.4, §3.9; 0.24).
pub const SYSUSERS_FRAGMENT: &str = "/usr/lib/nv-stx/core/share/sysusers.d/nv-stx.conf";

/// A provider release's `sysusers.d` fragment, relative to its release tree (a `data/**` file, SEAM-16 §3.5): the
/// account its provider process runs as (SEAM-19 §3.2 account rule, §3.4). `nv-stx-helper`'s InstallRelease applies
/// it; `cargo xtask package-provider` packs it.
pub const RELEASE_SYSUSERS: &str = "data/sysusers.d/nv-stx-provider.conf";

/// The core `tmpfiles.d` fragment, as installed by the core-only package (SEAM-19 §3.9; 0.24).
pub const TMPFILES_FRAGMENT: &str = "/usr/lib/nv-stx/core/share/tmpfiles.d/nv-stx.conf";

/// The `systemd-sysusers` binary `prepare` runs, by absolute path (never through `PATH`).
pub const SYSTEMD_SYSUSERS: &str = "/usr/bin/systemd-sysusers";

/// The `systemd-tmpfiles` binary `prepare` runs, by absolute path (never through `PATH`).
pub const SYSTEMD_TMPFILES: &str = "/usr/bin/systemd-tmpfiles";

/// The `getent` binary `prepare` cross-checks the account files with, by absolute path.
pub const GETENT: &str = "/usr/bin/getent";

/// The only trees a core `tmpfiles.d` line may name (SEAM-19 §3.6 "`prepare` rules"): a listed path equals one of
/// these or lies under it.
pub const ALLOWED_ROOTS: [&str; 4] = [
    "/etc/nv-stx",
    "/var/lib/nv-stx",
    "/var/cache/nv-stx",
    "/run/nv-stx",
];

/// The largest fragment either parser accepts, in bytes (SEAM-19 §3.6 "`prepare` rules": at most 64 KiB).
pub const MAX_FRAGMENT_BYTES: u64 = 64 << 10;

/// The superuser's account and group name.
pub const ROOT_ACCOUNT: &str = "root";

/// The agent's account, and its primary group of the same name (SEAM-19 §3.4).
pub const AGENT_ACCOUNT: &str = "nvstx-agent";

/// The groups the core fragment creates for the agent to join (SEAM-19 §3.4): `nvstx-admin`, `nvstx-recovery`,
/// `nvstx-mdadmin` and `nvstx-svcadmit`. The agent joins `nvstx-svcadmit` only so it can give the service-admission
/// socket `agent/svcadmit.sock` (SEAM-12 0x0008) its group without `CAP_CHOWN`; supervised role accounts join it from
/// their own release's fragment, never from the core's.
pub const AGENT_GROUPS: [&str; 4] = [
    "nvstx-admin",
    "nvstx-recovery",
    "nvstx-mdadmin",
    "nvstx-svcadmit",
];

/// Every name the core `sysusers.d` fragment may mention: the agent and its four groups.
pub const CORE_ACCOUNT_NAMES: [&str; 5] = [
    AGENT_ACCOUNT,
    "nvstx-admin",
    "nvstx-recovery",
    "nvstx-mdadmin",
    "nvstx-svcadmit",
];

/// The agent's home directory (SEAM-19 §3.4, §3.9).
pub const AGENT_HOME: &str = "/var/lib/nv-stx/agent";

/// An owner or group a core `tmpfiles.d` line may name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Principal {
    /// `root`.
    Root,
    /// `nvstx-agent`.
    Agent,
}

impl Principal {
    /// The account or group name as the fragment spells it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Root => ROOT_ACCOUNT,
            Self::Agent => AGENT_ACCOUNT,
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        match name {
            ROOT_ACCOUNT => Some(Self::Root),
            AGENT_ACCOUNT => Some(Self::Agent),
            _ => None,
        }
    }
}

/// One `d` line of the core `tmpfiles.d` fragment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirSpec {
    /// The absolute, normalised path, under one of [`ALLOWED_ROOTS`].
    pub path: String,
    /// The permission bits, at most `0o777` (no setuid, setgid or sticky bit).
    pub mode: u16,
    /// The declared owner.
    pub user: Principal,
    /// The declared group.
    pub group: Principal,
}

impl DirSpec {
    /// The path relative to `/` (the leading `/` stripped once), the form a walker resolves beneath a root
    /// descriptor. Never empty: no allowed root is `/`.
    #[must_use]
    pub fn relative(&self) -> &str {
        self.path.strip_prefix('/').unwrap_or(&self.path)
    }
}

/// The `u` line of the core `sysusers.d` fragment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SysUser {
    /// The account name; always [`AGENT_ACCOUNT`].
    pub name: String,
    /// The GECOS description, if the line gives one (quotes removed); `None` for `-`.
    pub gecos: Option<String>,
    /// The home directory; always [`AGENT_HOME`].
    pub home: String,
}

/// An `m` line: `user` joins `group`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Membership {
    /// The user; always [`AGENT_ACCOUNT`].
    pub user: String,
    /// The group; one of [`AGENT_GROUPS`].
    pub group: String,
}

/// The parsed core `sysusers.d` fragment, in file order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SysusersSpec {
    /// The `g` lines' names.
    pub groups: Vec<String>,
    /// The one `u` line.
    pub user: SysUser,
    /// The `m` lines.
    pub memberships: Vec<Membership>,
}

/// The grammar rule a fragment broke.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FragmentRule {
    /// The fragment is larger than [`MAX_FRAGMENT_BYTES`].
    TooLarge,
    /// The fragment is not UTF-8.
    NotUtf8,
    /// A control character other than a tab, or a backslash, anywhere in the fragment (no escapes, no
    /// continuation lines, no carriage returns).
    ForbiddenCharacter,
    /// A `%` specifier anywhere outside a comment.
    Specifier,
    /// A quote where none is allowed, or an unterminated or embedded quote.
    Quote,
    /// A line type other than the subset's (`d`; or `g`, `u`, `m`; or `u`, `m` in a release's fragment; or `d`, `D`,
    /// `f`, `z` in a role's `tmpfiles.d` fragment).
    LineType,
    /// The wrong number of fields for the line type.
    FieldCount,
    /// A path that does not start with `/`.
    PathNotAbsolute,
    /// A path with an empty, `.` or `..` component, or a trailing `/`.
    PathNotNormalised,
    /// A path byte outside ASCII letters, digits, `-`, `_`, `.` and `/`.
    PathCharacter,
    /// A path that is neither one of [`ALLOWED_ROOTS`] nor under one.
    PathOutsideRoots,
    /// A path, group, user or membership listed twice.
    Duplicate,
    /// A mode that is not exactly four octal digits.
    ModeSyntax,
    /// A mode with the setuid, setgid or sticky bit.
    ModeSpecialBits,
    /// A `tmpfiles.d` owner or group outside {`root`, `nvstx-agent`}.
    UnknownPrincipal,
    /// A `tmpfiles.d` age other than `-`.
    Age,
    /// A root-owned listed path under a listed path that root does not own.
    RootUnderNonRootParent,
    /// A `sysusers.d` name outside the five the core may declare, or in the wrong position; in a release's fragment,
    /// a user other than the release's own account or a group the caller does not allow it.
    UnknownAccount,
    /// A `sysusers.d` id field other than `-`.
    IdPinned,
    /// The `u` line's home is not the account's: [`AGENT_HOME`] in the core fragment, `-` in a release's.
    Home,
    /// The `u` line's shell is not `-`.
    Shell,
    /// The `sysusers.d` fragment has no `u` line.
    UserMissing,
    /// A role `tmpfiles.d` line type carrying a modifier (`!`, `+`, `-`, `=`, `~`, `^`, `$`), as in `d!` or `z+`.
    LineModifier,
    /// A role `tmpfiles.d` line with an argument (a seventh field), such as an `f` line's content.
    Argument,
    /// A role `tmpfiles.d` `D` line outside `/run/nv-stx/`: only volatile directories may be emptied.
    VolatileOutsideRun,
    /// A role `tmpfiles.d` mode with the setuid or sticky bit (only setgid is allowed).
    ModeSetuidOrSticky,
    /// A role `tmpfiles.d` mode that others can write (the other bits must lie within `r-x`).
    ModeWorldWritable,
    /// A role `tmpfiles.d` line that passed the generic rules but is not a line of the role's compiled row: its type,
    /// path, mode, user and group must all equal one row line's.
    NotOnRow,
    /// A role `tmpfiles.d` fragment missing a line of its compiled row (reported at line 0).
    RowLineMissing,
}

impl FragmentRule {
    /// The rule's stable name, for the refusal log line.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::TooLarge => "too_large",
            Self::NotUtf8 => "not_utf8",
            Self::ForbiddenCharacter => "forbidden_character",
            Self::Specifier => "specifier",
            Self::Quote => "quote",
            Self::LineType => "line_type",
            Self::FieldCount => "field_count",
            Self::PathNotAbsolute => "path_not_absolute",
            Self::PathNotNormalised => "path_not_normalised",
            Self::PathCharacter => "path_character",
            Self::PathOutsideRoots => "path_outside_roots",
            Self::Duplicate => "duplicate",
            Self::ModeSyntax => "mode_syntax",
            Self::ModeSpecialBits => "mode_special_bits",
            Self::UnknownPrincipal => "unknown_principal",
            Self::Age => "age",
            Self::RootUnderNonRootParent => "root_under_non_root_parent",
            Self::UnknownAccount => "unknown_account",
            Self::IdPinned => "id_pinned",
            Self::Home => "home",
            Self::Shell => "shell",
            Self::UserMissing => "user_missing",
            Self::LineModifier => "line_modifier",
            Self::Argument => "argument",
            Self::VolatileOutsideRun => "volatile_outside_run",
            Self::ModeSetuidOrSticky => "mode_setuid_or_sticky",
            Self::ModeWorldWritable => "mode_world_writable",
            Self::NotOnRow => "not_on_row",
            Self::RowLineMissing => "row_line_missing",
        }
    }
}

impl fmt::Display for FragmentRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A fragment refused by its grammar: the 1-based line and the rule. Line 0 means the whole fragment (its size or
/// encoding, or a missing `u` line).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FragmentError {
    /// The 1-based line, or 0 for the whole fragment.
    pub line: usize,
    /// The rule the line broke.
    pub rule: FragmentRule,
}

impl fmt::Display for FragmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line == 0 {
            write!(f, "fragment refused: {}", self.rule)
        } else {
            write!(f, "fragment refused at line {}: {}", self.line, self.rule)
        }
    }
}

impl std::error::Error for FragmentError {}

const fn refuse(line: usize, rule: FragmentRule) -> FragmentError {
    FragmentError { line, rule }
}

/// One whitespace-separated field; `quoted` when it was written as `"..."` (quotes removed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Field<'a> {
    text: &'a str,
    quoted: bool,
}

/// The non-comment lines of a fragment as (1-based line number, fields), after the whole-fragment checks.
fn lines(bytes: &[u8]) -> Result<Vec<(usize, Vec<Field<'_>>)>, FragmentError> {
    if u64::try_from(bytes.len()).map_or(true, |n| n > MAX_FRAGMENT_BYTES) {
        return Err(refuse(0, FragmentRule::TooLarge));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| refuse(0, FragmentRule::NotUtf8))?;
    let mut out = Vec::new();
    for (index, line) in text.split('\n').enumerate() {
        let number = index.saturating_add(1);
        if line
            .chars()
            .any(|c| (c.is_control() && c != '\t') || c == '\\')
        {
            return Err(refuse(number, FragmentRule::ForbiddenCharacter));
        }
        let body = line.trim_start_matches([' ', '\t']);
        if body.is_empty() || body.starts_with('#') {
            continue;
        }
        if body.contains('%') {
            return Err(refuse(number, FragmentRule::Specifier));
        }
        out.push((number, fields(body).map_err(|rule| refuse(number, rule))?));
    }
    Ok(out)
}

/// Splits a line into fields on spaces and tabs. A field that starts with `"` runs to the next `"`, which must end
/// the field; a quote anywhere else is refused.
fn fields(line: &str) -> Result<Vec<Field<'_>>, FragmentRule> {
    let mut out = Vec::new();
    let mut rest = line;
    loop {
        rest = rest.trim_start_matches([' ', '\t']);
        if rest.is_empty() {
            return Ok(out);
        }
        if let Some(inner) = rest.strip_prefix('"') {
            let (text, after) = inner.split_once('"').ok_or(FragmentRule::Quote)?;
            if !(after.is_empty() || after.starts_with([' ', '\t'])) {
                return Err(FragmentRule::Quote);
            }
            out.push(Field { text, quoted: true });
            rest = after;
        } else {
            let end = rest.find([' ', '\t']).unwrap_or(rest.len());
            let (text, after) = rest.split_at_checked(end).ok_or(FragmentRule::FieldCount)?;
            if text.contains('"') {
                return Err(FragmentRule::Quote);
            }
            out.push(Field {
                text,
                quoted: false,
            });
            rest = after;
        }
    }
}

/// The text of an unquoted field; a quoted one is refused.
fn plain<'a>(field: &Field<'a>) -> Result<&'a str, FragmentRule> {
    if field.quoted {
        Err(FragmentRule::Quote)
    } else {
        Ok(field.text)
    }
}

/// Exactly `N` fields; the caller checks each one's quoting.
fn exact<'a, const N: usize>(fields: &[Field<'a>]) -> Result<[Field<'a>; N], FragmentRule> {
    <[Field<'a>; N]>::try_from(fields).map_err(|_| FragmentRule::FieldCount)
}

/// An absolute, normalised path of plain bytes: no empty, `.` or `..` component, no trailing `/`.
fn path_shape(path: &str) -> Result<(), FragmentRule> {
    let rel = path
        .strip_prefix('/')
        .ok_or(FragmentRule::PathNotAbsolute)?;
    if !path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
    {
        return Err(FragmentRule::PathCharacter);
    }
    if rel
        .split('/')
        .any(|c| c.is_empty() || c == "." || c == "..")
    {
        return Err(FragmentRule::PathNotNormalised);
    }
    Ok(())
}

fn check_path(path: &str) -> Result<(), FragmentRule> {
    path_shape(path)?;
    let allowed = ALLOWED_ROOTS.iter().any(|root| {
        path == *root
            || path
                .strip_prefix(root)
                .is_some_and(|tail| tail.starts_with('/'))
    });
    if allowed {
        Ok(())
    } else {
        Err(FragmentRule::PathOutsideRoots)
    }
}

/// Exactly four octal digits.
fn mode_digits(text: &str) -> Result<u16, FragmentRule> {
    if text.len() != 4 || !text.bytes().all(|b| matches!(b, b'0'..=b'7')) {
        return Err(FragmentRule::ModeSyntax);
    }
    u16::from_str_radix(text, 8).map_err(|_| FragmentRule::ModeSyntax)
}

fn parse_mode(text: &str) -> Result<u16, FragmentRule> {
    let mode = mode_digits(text)?;
    // the prepare rules refuse a setuid, setgid or sticky directory mode
    if mode & 0o7000 != 0 {
        return Err(FragmentRule::ModeSpecialBits);
    }
    Ok(mode)
}

fn tmpfiles_line(fields: &[Field<'_>]) -> Result<DirSpec, FragmentRule> {
    if fields.first().map(|f| (f.text, f.quoted)) != Some(("d", false)) {
        return Err(FragmentRule::LineType);
    }
    let [_, path, mode, user, group, age] = exact::<6>(fields)?;
    let path = plain(&path)?;
    check_path(path)?;
    let mode = parse_mode(plain(&mode)?)?;
    let user = Principal::from_name(plain(&user)?).ok_or(FragmentRule::UnknownPrincipal)?;
    let group = Principal::from_name(plain(&group)?).ok_or(FragmentRule::UnknownPrincipal)?;
    if plain(&age)? != "-" {
        return Err(FragmentRule::Age);
    }
    Ok(DirSpec {
        path: path.to_owned(),
        mode,
        user,
        group,
    })
}

/// Whether `ancestor` is a proper ancestor of `path` (both normalised and absolute).
fn is_under(path: &str, ancestor: &str) -> bool {
    path.strip_prefix(ancestor)
        .is_some_and(|tail| tail.starts_with('/'))
}

/// Parses the core `tmpfiles.d` fragment's strict `d`-only subset (SEAM-19 §3.6 "`prepare` rules").
///
/// # Errors
/// [`FragmentError`] naming the first line that breaks a rule, or line 0 for the size or encoding.
pub fn parse_tmpfiles(bytes: &[u8]) -> Result<Vec<DirSpec>, FragmentError> {
    let mut specs: Vec<(usize, DirSpec)> = Vec::new();
    let mut seen = BTreeSet::new();
    for (number, fields) in lines(bytes)? {
        let spec = tmpfiles_line(&fields).map_err(|rule| refuse(number, rule))?;
        if !seen.insert(spec.path.clone()) {
            return Err(refuse(number, FragmentRule::Duplicate));
        }
        specs.push((number, spec));
    }
    // INV-DEP-66 prepare: a root-owned listed path never sits under a listed path another uid owns and can rename.
    for (number, spec) in &specs {
        if spec.user == Principal::Root
            && specs.iter().any(|(_, other)| {
                other.user != Principal::Root && is_under(&spec.path, &other.path)
            })
        {
            return Err(refuse(*number, FragmentRule::RootUnderNonRootParent));
        }
    }
    Ok(specs.into_iter().map(|(_, spec)| spec).collect())
}

fn id_is_dash(field: &Field<'_>) -> Result<(), FragmentRule> {
    if plain(field)? == "-" {
        Ok(())
    } else {
        Err(FragmentRule::IdPinned)
    }
}

/// Parses the core `sysusers.d` fragment's strict subset (SEAM-19 §3.4, §3.6 "`prepare` rules").
///
/// # Errors
/// [`FragmentError`] naming the first line that breaks a rule; line 0 for the size, the encoding or a missing `u`
/// line.
pub fn parse_sysusers(bytes: &[u8]) -> Result<SysusersSpec, FragmentError> {
    let mut groups: Vec<String> = Vec::new();
    let mut user: Option<SysUser> = None;
    let mut memberships: Vec<Membership> = Vec::new();
    for (number, fields) in lines(bytes)? {
        let at = |rule| refuse(number, rule);
        let kind = fields.first().map(|f| (f.text, f.quoted));
        match kind {
            Some(("g", false)) => {
                let [_, name, id] = exact::<3>(&fields).map_err(at)?;
                let name = plain(&name).map_err(at)?;
                if !(AGENT_GROUPS.contains(&name) || name == AGENT_ACCOUNT) {
                    return Err(at(FragmentRule::UnknownAccount));
                }
                id_is_dash(&id).map_err(at)?;
                if groups.iter().any(|g| g == name) {
                    return Err(at(FragmentRule::Duplicate));
                }
                groups.push(name.to_owned());
            }
            Some(("u", false)) => {
                let [_, name, id, gecos, home, shell] = exact::<6>(&fields).map_err(at)?;
                let name = plain(&name).map_err(at)?;
                if name != AGENT_ACCOUNT {
                    return Err(at(FragmentRule::UnknownAccount));
                }
                id_is_dash(&id).map_err(at)?;
                let gecos = match gecos {
                    Field {
                        text: "-",
                        quoted: false,
                    } => None,
                    Field { text, quoted: true } => Some(text.to_owned()),
                    Field { quoted: false, .. } => return Err(at(FragmentRule::Quote)),
                };
                if plain(&home).map_err(at)? != AGENT_HOME {
                    return Err(at(FragmentRule::Home));
                }
                if plain(&shell).map_err(at)? != "-" {
                    return Err(at(FragmentRule::Shell));
                }
                if user.is_some() {
                    return Err(at(FragmentRule::Duplicate));
                }
                user = Some(SysUser {
                    name: name.to_owned(),
                    gecos,
                    home: AGENT_HOME.to_owned(),
                });
            }
            Some(("m", false)) => {
                let [_, member, group] = exact::<3>(&fields).map_err(at)?;
                let member = plain(&member).map_err(at)?;
                let group = plain(&group).map_err(at)?;
                if member != AGENT_ACCOUNT || !AGENT_GROUPS.contains(&group) {
                    return Err(at(FragmentRule::UnknownAccount));
                }
                let m = Membership {
                    user: member.to_owned(),
                    group: group.to_owned(),
                };
                if memberships.contains(&m) {
                    return Err(at(FragmentRule::Duplicate));
                }
                memberships.push(m);
            }
            _ => return Err(at(FragmentRule::LineType)),
        }
    }
    let user = user.ok_or(FragmentError {
        line: 0,
        rule: FragmentRule::UserMissing,
    })?;
    Ok(SysusersSpec {
        groups,
        user,
        memberships,
    })
}

/// A provider release's parsed `sysusers.d` fragment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseAccount {
    /// The one `u` line's account; always the caller's.
    pub name: String,
    /// The GECOS description, if the line gives one (quotes removed); `None` for `-`.
    pub gecos: Option<String>,
    /// The groups the `m` lines add the account to, in file order.
    pub groups: Vec<String>,
}

/// Parses a provider release's `sysusers.d` fragment ([`RELEASE_SYSUSERS`]; SEAM-19 §3.2 account rule, §3.4).
///
/// `account` is the release's own §3.2 account and `allowed` the supplementary groups §3.4's table gives it; the
/// caller derives both from the verified manifest and its compiled tables, never from the fragment. The subset: one
/// `u` line, `u <account> - <"GECOS"|-> - -` (no pinned id, no home, the default shell; the account's primary group
/// is the one of its name that the line creates), and `m <account> <group>` lines with `group` in `allowed`, each
/// at most once. Any other user, group, line type (a `g` line included) or field is refused.
///
/// # Errors
/// [`FragmentError`] naming the first line that breaks a rule; line 0 for the size, the encoding or a missing `u`
/// line.
pub fn parse_release_sysusers(
    bytes: &[u8],
    account: &str,
    allowed: &[&str],
) -> Result<ReleaseAccount, FragmentError> {
    account_fragment(bytes, account, allowed, &[]).map(|(a, _)| a)
}

/// A role release's `sysusers.d` fragment, relative to its release tree (SEAM-19 §3.4 "every other account comes with
/// the release that uses it"): the role account its role unit runs as. `nv-stx-helper`'s InstallRelease checks it with
/// [`parse_role_sysusers`] against the [`ROLE_ACCOUNTS`] row of the unit the verified manifest names, then applies it
/// by this fixed path below the installed release; `cargo xtask package-service` packs it.
pub const RELEASE_ROLE_SYSUSERS: &str = "share/sysusers.d/nv-stx-role.conf";

/// The account a role release may bring (SEAM-19 §3.4 accounts table, as shipped in `packaging/<role>/sysusers.d/`):
/// the role unit it runs (the row's key, matched against the verified manifest's `units[]`), its account, the
/// supplementary groups the account may join and the groups the fragment may create. Never read from a release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoleAccountRow {
    /// The role unit (`User=` [`Self::account`]), as the release's manifest lists it in `units[]`.
    pub unit: &'static str,
    /// The account the role unit runs as; its primary group is the one of its name the `u` line creates.
    pub account: &'static str,
    /// The supplementary groups an `m` line may add the account to.
    pub member_of: &'static [&'static str],
    /// The groups a `g <name> -` line may create (no pinned id).
    pub creates: &'static [&'static str],
}

/// The role accounts a data-service release brings (SEAM-19 §3.4; the XO's q134: a fresh node has them after the
/// release's InstallRelease, with no operator step). Each row is the shipped fragment's ceiling: storage's account
/// joins `nvstx-svcadmit` (the agent's service-admission socket) and its fragment creates group `nvstx-lb` (the group
/// of `/run/nv-stx/storage`, which the lb reaches); the lb's account joins `nvstx-svcadmit`. The TiKV and PD
/// third-party-runtime releases (TPR first install) bring their one shared account, `nvstx-tikv`, which joins and
/// creates nothing (`packaging/meta/sysusers.d/nv-stx-tikv.conf`, packed by `cargo xtask package-runtime`); a row per
/// unit, as each release names one. No row names `root`, `wheel`, `sudo`, `adm` or any core administration group, and
/// a fragment names nothing outside its row.
pub const ROLE_ACCOUNTS: [RoleAccountRow; 4] = [
    RoleAccountRow {
        unit: "nv-stx-storage.service",
        account: "nvstx-storage",
        member_of: &["nvstx-svcadmit"],
        creates: &["nvstx-lb"],
    },
    RoleAccountRow {
        unit: "nv-stx-lb.service",
        account: "nvstx-lb",
        member_of: &["nvstx-svcadmit"],
        creates: &[],
    },
    RoleAccountRow {
        unit: "nv-stx-tikv.service",
        account: META_ACCOUNT,
        member_of: &[],
        creates: &[],
    },
    RoleAccountRow {
        unit: "nv-stx-pd.service",
        account: META_ACCOUNT,
        member_of: &[],
        creates: &[],
    },
];

/// The one account the TiKV and PD members share (SEAM-19 §3.4 table).
const META_ACCOUNT: &str = "nvstx-tikv";

/// The [`ROLE_ACCOUNTS`] row of `unit`, or `None`.
#[must_use]
pub fn role_account(unit: &str) -> Option<&'static RoleAccountRow> {
    ROLE_ACCOUNTS.iter().find(|r| r.unit == unit)
}

/// Parses a role release's `sysusers.d` fragment ([`RELEASE_ROLE_SYSUSERS`]) against its compiled `row`: the subset of
/// [`parse_release_sysusers`] for `row.account` and `row.member_of`, plus `g <group> -` lines for the groups of
/// `row.creates`, each at most once (no pinned id). Returns the account and the groups the fragment creates, in file
/// order. Any other user, group, line type or field refuses the whole fragment.
///
/// # Errors
/// [`FragmentError`] naming the first line that breaks a rule; line 0 for the size, the encoding or a missing `u`
/// line.
pub fn parse_role_sysusers(
    bytes: &[u8],
    row: &RoleAccountRow,
) -> Result<(ReleaseAccount, Vec<String>), FragmentError> {
    account_fragment(bytes, row.account, row.member_of, row.creates)
}

/// The shared body of [`parse_release_sysusers`] and [`parse_role_sysusers`]: one `u` line for `account`, `m` lines of
/// `account` into `allowed`, and `g <group> -` lines for `creates` (empty for a provider release, so a `g` line is
/// refused there as before).
fn account_fragment(
    bytes: &[u8],
    account: &str,
    allowed: &[&str],
    creates: &[&str],
) -> Result<(ReleaseAccount, Vec<String>), FragmentError> {
    let mut user: Option<Option<String>> = None;
    let mut groups: Vec<String> = Vec::new();
    let mut created: Vec<String> = Vec::new();
    for (number, fields) in lines(bytes)? {
        let at = |rule| refuse(number, rule);
        match fields.first().map(|f| (f.text, f.quoted)) {
            Some(("g", false)) if !creates.is_empty() => {
                let [_, name, id] = exact::<3>(&fields).map_err(at)?;
                let name = plain(&name).map_err(at)?;
                if !creates.contains(&name) {
                    return Err(at(FragmentRule::UnknownAccount));
                }
                id_is_dash(&id).map_err(at)?;
                if created.iter().any(|g| g == name) {
                    return Err(at(FragmentRule::Duplicate));
                }
                created.push(name.to_owned());
            }
            Some(("u", false)) => {
                let [_, name, id, gecos, home, shell] = exact::<6>(&fields).map_err(at)?;
                if plain(&name).map_err(at)? != account {
                    return Err(at(FragmentRule::UnknownAccount));
                }
                id_is_dash(&id).map_err(at)?;
                let gecos = match gecos {
                    Field {
                        text: "-",
                        quoted: false,
                    } => None,
                    Field { text, quoted: true } => Some(text.to_owned()),
                    Field { quoted: false, .. } => return Err(at(FragmentRule::Quote)),
                };
                if plain(&home).map_err(at)? != "-" {
                    return Err(at(FragmentRule::Home));
                }
                if plain(&shell).map_err(at)? != "-" {
                    return Err(at(FragmentRule::Shell));
                }
                if user.replace(gecos).is_some() {
                    return Err(at(FragmentRule::Duplicate));
                }
            }
            Some(("m", false)) => {
                let [_, member, group] = exact::<3>(&fields).map_err(at)?;
                let group = plain(&group).map_err(at)?;
                if plain(&member).map_err(at)? != account || !allowed.contains(&group) {
                    return Err(at(FragmentRule::UnknownAccount));
                }
                if groups.iter().any(|g| g == group) {
                    return Err(at(FragmentRule::Duplicate));
                }
                groups.push(group.to_owned());
            }
            _ => return Err(at(FragmentRule::LineType)),
        }
    }
    let gecos = user.ok_or(FragmentError {
        line: 0,
        rule: FragmentRule::UserMissing,
    })?;
    Ok((
        ReleaseAccount {
            name: account.to_owned(),
            gecos,
            groups,
        },
        created,
    ))
}

/// A role release's `tmpfiles.d` fragment, relative to its release tree (SEAM-19 §3.9; nv-stx3's ruling (b) and Q5,
/// EX-D0-08): the directories its role unit needs. `nv-stx-helper` takes it only when the release's pinned manifest
/// lists it, holds its bytes to the listed SHA-256, checks it with [`parse_role_tmpfiles`] against the [`ROLE_TMPFILES`]
/// row of the unit that manifest names and applies it with `systemd-tmpfiles --create` on
/// this fixed path below the installed release, at InstallRelease and again before each start of the role unit (its
/// active release's file); never through a `tmpfiles.d` directory. `cargo xtask package-service` packs it.
pub const RELEASE_ROLE_TMPFILES: &str = "share/tmpfiles.d/nv-stx-role.conf";

/// The only tree where a role `tmpfiles.d` fragment may have a `D` line (volatile; ruling (b) addition): under
/// `/var/lib/nv-stx` a data directory is never emptied.
pub const ROLE_VOLATILE_ROOT: &str = "/run/nv-stx";

/// One line of a role's compiled `tmpfiles.d` row: a fragment line is accepted only when its type, path, mode, user
/// and group equal these (its age is always `-`, and it has no argument).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoleTmpfilesEntry {
    /// The line type.
    pub kind: RoleTmpfilesType,
    /// The absolute, canonical path, compared byte for byte (no prefix or glob match).
    pub path: &'static str,
    /// The mode bits.
    pub mode: u16,
    /// The owner.
    pub user: &'static str,
    /// The group.
    pub group: &'static str,
}

/// A `d` row line.
const fn dir(
    path: &'static str,
    mode: u16,
    user: &'static str,
    group: &'static str,
) -> RoleTmpfilesEntry {
    RoleTmpfilesEntry {
        kind: RoleTmpfilesType::Dir,
        path,
        mode,
        user,
        group,
    }
}

/// What a role release's `tmpfiles.d` fragment declares (nv-stx3's SEAM-19 rulings (b), Q1-Q3 and the exact-match
/// ruling of 22 November 2026), compiled, never read from a release: the row's key is the role unit the verified
/// manifest names, and its [`Self::lines`] are the authority the fragment must equal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoleTmpfilesRow {
    /// The role unit, as the release's manifest lists it in `units[]` (the [`ROLE_ACCOUNTS`] row of the same unit).
    pub unit: &'static str,
    /// The role account (the unit's `User=`).
    pub account: &'static str,
    /// Every line the role's fragment carries, no more and no fewer: the shipped `packaging/<role>/tmpfiles.d/`
    /// fragment's lines, in its order.
    pub lines: &'static [RoleTmpfilesEntry],
}

/// The role `tmpfiles.d` rows: storage, lb, TiKV and PD, the [`ROLE_ACCOUNTS`] units. Q1: storage's
/// `/srv/nv-stx/pools` is the one root-owned line; Q2: the agent owns exactly the role's services directory, `2750`,
/// the role's group; every other line is the role account's. The TiKV and PD releases carry one shared fragment
/// (`packaging/meta/tmpfiles.d/nv-stx-meta.conf`), so both rows hold its five lines.
pub const ROLE_TMPFILES: [RoleTmpfilesRow; 4] = [
    RoleTmpfilesRow {
        unit: "nv-stx-storage.service",
        account: "nvstx-storage",
        lines: &[
            dir("/srv/nv-stx/pools", 0o755, "root", "root"),
            dir(
                "/var/lib/nv-stx/storage",
                0o700,
                "nvstx-storage",
                "nvstx-storage",
            ),
            dir(
                "/var/lib/nv-stx/services/storage",
                0o2750,
                AGENT_ACCOUNT,
                "nvstx-storage",
            ),
            // CP-001 / S4.23 T2 (b) P1: the webhook files, the helper's install_webhook_file's directory
            dir(
                "/var/lib/nv-stx/services/storage/webhook",
                0o700,
                "nvstx-storage",
                "nvstx-storage",
            ),
            dir(
                "/var/lib/nv-stx/keys/storage",
                0o700,
                "nvstx-storage",
                "nvstx-storage",
            ),
            dir(
                "/var/lib/nv-stx/producers/nvstx-storage",
                0o700,
                "nvstx-storage",
                "nvstx-storage",
            ),
            dir("/run/nv-stx/storage", 0o2750, "nvstx-storage", "nvstx-lb"),
            dir(
                "/run/nv-stx/mdbroker",
                0o2750,
                "nvstx-storage",
                "nvstx-mdadmin",
            ),
            dir(
                "/run/nv-stx/supervisor/storage",
                0o2750,
                "nvstx-storage",
                AGENT_ACCOUNT,
            ),
            dir(
                "/run/nv-stx/workers",
                0o711,
                "nvstx-storage",
                "nvstx-storage",
            ),
        ],
    },
    RoleTmpfilesRow {
        unit: "nv-stx-lb.service",
        account: "nvstx-lb",
        lines: &[
            dir("/var/lib/nv-stx/lb", 0o700, "nvstx-lb", "nvstx-lb"),
            dir(
                "/var/lib/nv-stx/services/lb",
                0o2750,
                AGENT_ACCOUNT,
                "nvstx-lb",
            ),
            dir("/var/lib/nv-stx/keys/lb", 0o700, "nvstx-lb", "nvstx-lb"),
            dir(
                "/var/lib/nv-stx/producers/nvstx-lb",
                0o700,
                "nvstx-lb",
                "nvstx-lb",
            ),
            dir(
                "/run/nv-stx/supervisor/lb",
                0o2750,
                "nvstx-lb",
                AGENT_ACCOUNT,
            ),
            dir("/run/nv-stx/lbworkers", 0o711, "nvstx-lb", "nvstx-lb"),
        ],
    },
    RoleTmpfilesRow {
        unit: "nv-stx-tikv.service",
        account: META_ACCOUNT,
        lines: &META_TMPFILES_LINES,
    },
    RoleTmpfilesRow {
        unit: "nv-stx-pd.service",
        account: META_ACCOUNT,
        lines: &META_TMPFILES_LINES,
    },
];

/// The TiKV and PD releases' shared `tmpfiles.d` row (SEAM-19 §3.9): both data directories and the keys directory the
/// account's, and each member's services directory the agent's, `2750`, the account's group.
const META_TMPFILES_LINES: [RoleTmpfilesEntry; 5] = [
    dir("/var/lib/nv-stx/tikv", 0o700, META_ACCOUNT, META_ACCOUNT),
    dir("/var/lib/nv-stx/pd", 0o700, META_ACCOUNT, META_ACCOUNT),
    dir(
        "/var/lib/nv-stx/keys/tikv",
        0o700,
        META_ACCOUNT,
        META_ACCOUNT,
    ),
    dir(
        "/var/lib/nv-stx/services/metadata-tikv",
        0o2750,
        AGENT_ACCOUNT,
        META_ACCOUNT,
    ),
    dir(
        "/var/lib/nv-stx/services/metadata-pd",
        0o2750,
        AGENT_ACCOUNT,
        META_ACCOUNT,
    ),
];

/// The [`ROLE_TMPFILES`] row of `unit`, or `None`.
#[must_use]
pub fn role_tmpfiles(unit: &str) -> Option<&'static RoleTmpfilesRow> {
    ROLE_TMPFILES.iter().find(|r| r.unit == unit)
}

/// The line types a role `tmpfiles.d` fragment may use (ruling (b)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoleTmpfilesType {
    /// `d`: create a directory, adjusting its mode and owner.
    Dir,
    /// `D`: as `d`, and emptied by `--remove`, which the helper never passes; only under [`ROLE_VOLATILE_ROOT`].
    VolatileDir,
    /// `f`: create an empty file if absent (no argument, so no content).
    File,
    /// `z`: adjust an existing path's mode and owner.
    Adjust,
}

/// One role `tmpfiles.d` line through the generic rules, then matched to a line of `row` (type, path, mode, user and
/// group all equal).
fn role_tmpfiles_line(
    fields: &[Field<'_>],
    row: &'static RoleTmpfilesRow,
) -> Result<&'static RoleTmpfilesEntry, FragmentRule> {
    let ty = plain(fields.first().ok_or(FragmentRule::FieldCount)?)?;
    let kind = match ty {
        "d" => RoleTmpfilesType::Dir,
        "D" => RoleTmpfilesType::VolatileDir,
        "f" => RoleTmpfilesType::File,
        "z" => RoleTmpfilesType::Adjust,
        t if t
            .get(1..)
            .is_some_and(|m| !m.is_empty() && m.chars().all(|c| "!+-=~^$".contains(c))) =>
        {
            return Err(FragmentRule::LineModifier);
        }
        _ => return Err(FragmentRule::LineType),
    };
    if fields.len() > 6 {
        return Err(FragmentRule::Argument);
    }
    let [_, path, mode, user, group, age] = exact::<6>(fields)?;
    let path = plain(&path)?;
    // a canonical path or nothing: never normalised into a match
    path_shape(path)?;
    if kind == RoleTmpfilesType::VolatileDir && !is_under(path, ROLE_VOLATILE_ROOT) {
        return Err(FragmentRule::VolatileOutsideRun);
    }
    let mode = mode_digits(plain(&mode)?)?;
    // ruling Q3: setgid allowed, setuid never; a sticky bit has no use once others cannot write
    if mode & 0o5000 != 0 {
        return Err(FragmentRule::ModeSetuidOrSticky);
    }
    if mode & 0o002 != 0 {
        return Err(FragmentRule::ModeWorldWritable);
    }
    let user = plain(&user)?;
    let group = plain(&group)?;
    if plain(&age)? != "-" {
        return Err(FragmentRule::Age);
    }
    // the exact-match ruling: the compiled row is the authority, so a line is accepted only as one of its lines
    row.lines
        .iter()
        .find(|e| {
            e.kind == kind && e.path == path && e.mode == mode && e.user == user && e.group == group
        })
        .ok_or(FragmentRule::NotOnRow)
}

/// Parses a role release's `tmpfiles.d` fragment ([`RELEASE_ROLE_TMPFILES`]) against its compiled `row` (nv-stx3's
/// SEAM-19 rulings (b), Q1-Q3 and the exact-match ruling, 22 November 2026). Every non-comment line first passes the
/// generic rules:
/// - the type is exactly `d`, `D`, `f` or `z` (no `L`, `C`, `r`, `R`, `x` or other type, no `!` or `+` modifier);
/// - there are exactly six fields: no argument, so an `f` line has no content;
/// - the path is absolute and canonical (no empty, `.` or `..` component, no trailing `/`, no glob or other byte
///   outside `[A-Za-z0-9._/-]`), and a `D` path is under `/run/nv-stx/`;
/// - the mode is four octal digits with neither setuid nor sticky bit (setgid is allowed) and no other-write bit;
/// - the age is `-`.
///
/// Then its type, path, mode, user and group must equal one line of `row.lines` byte for byte
/// ([`FragmentRule::NotOnRow`] otherwise), no path may appear twice, and every row line must be present
/// ([`FragmentRule::RowLineMissing`]); the order of the lines is free. One bad line refuses the whole fragment, so the caller applies nothing. Returns the
/// matched row lines in file order.
///
/// # Errors
/// [`FragmentError`] naming the first line that breaks a rule, or line 0 for the size, the encoding or a missing row
/// line.
pub fn parse_role_tmpfiles(
    bytes: &[u8],
    row: &'static RoleTmpfilesRow,
) -> Result<Vec<&'static RoleTmpfilesEntry>, FragmentError> {
    let mut out: Vec<&'static RoleTmpfilesEntry> = Vec::new();
    for (number, fields) in lines(bytes)? {
        let at = |rule| refuse(number, rule);
        let line = role_tmpfiles_line(&fields, row).map_err(at)?;
        if out.iter().any(|l| l.path == line.path) {
            return Err(at(FragmentRule::Duplicate));
        }
        out.push(line);
    }
    // every line is distinct and on the row, so equal counts mean the fragment covers the row exactly
    if out.len() != row.lines.len() {
        return Err(refuse(0, FragmentRule::RowLineMissing));
    }
    Ok(out)
}
