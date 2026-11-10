//! The account half of `nv-stx-helper prepare` (SEAM-19 §3.4, §3.6 "`prepare` rules"): the `/etc/passwd` and
//! `/etc/group` parse, the checks on the agent's account and groups, and the `getent` cross-check.
//!
//! Pure functions: the caller reads the files (through the root descriptor, after its trust checks) and runs
//! `getent`. Nothing here keeps or reports a GECOS field or a whole line; a refusal names the check, the account and
//! at most a uid or gid.

use nv_stx_config::core_layout::{AGENT_ACCOUNT, AGENT_GROUPS};

/// The agent's uid must be below this fixed bound: a system uid (nv-stx's Q16 ruling, 4 November 2026: never read
/// from `/etc/login.defs`, which would be a configuration input and could only loosen the check).
pub(crate) const SYSTEM_UID_LIMIT: u32 = 1000;

/// The worker uid ranges of SEAM-19 §3.4 (`nvstx-storage`'s workers, base 1 000 000, 65 536 slots) and §3.5 (the
/// conditional `nvstx-lb` workers, base 1 065 536, 4 096 slots), as (first, count). Both lie above
/// [`SYSTEM_UID_LIMIT`]; the explicit check keeps the rule readable if the bound ever moves.
pub(crate) const WORKER_UID_RANGES: [(u32, u32); 2] = [(1_000_000, 65_536), (1_065_536, 4_096)];

/// The shells that refuse a login. The agent's account must have one of them.
pub(crate) const NOLOGIN_SHELLS: [&str; 4] = [
    "/usr/sbin/nologin",
    "/sbin/nologin",
    "/usr/bin/false",
    "/bin/false",
];

/// One `/etc/passwd` entry, without its password and GECOS fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PasswdEntry {
    pub(crate) name: String,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) home: String,
    pub(crate) shell: String,
}

/// One `/etc/group` entry, without its password field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GroupEntry {
    pub(crate) name: String,
    pub(crate) gid: u32,
    pub(crate) members: Vec<String>,
}

/// The agent's numbers, once the checks pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AgentIds {
    /// `nvstx-agent`'s uid.
    pub(crate) uid: u32,
    /// Group `nvstx-agent`'s gid, which is also the account's primary gid.
    pub(crate) gid: u32,
}

/// A failed account check: the rule (`account_<check>`), the account or group it concerns and the number involved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AccountError {
    pub(crate) rule: &'static str,
    pub(crate) account: &'static str,
    pub(crate) uid: Option<u32>,
    pub(crate) gid: Option<u32>,
}

impl AccountError {
    const fn new(rule: &'static str, account: &'static str) -> Self {
        Self {
            rule,
            account,
            uid: None,
            gid: None,
        }
    }

    const fn uid(mut self, uid: u32) -> Self {
        self.uid = Some(uid);
        self
    }

    const fn gid(mut self, gid: u32) -> Self {
        self.gid = Some(gid);
        self
    }
}

/// The file the parse refers to, for the refusal.
const PASSWD: &str = "passwd";
const GROUP: &str = "group";

fn malformed(file: &'static str) -> AccountError {
    AccountError::new("account_file_malformed", file)
}

/// Parses `/etc/passwd` (or `getent passwd` output): seven `:`-separated fields per line, numeric uid and gid.
/// Blank lines are skipped; anything else malformed is refused.
pub(crate) fn parse_passwd(text: &str) -> Result<Vec<PasswdEntry>, AccountError> {
    let mut out = Vec::new();
    for line in text.lines().filter(|l| !l.is_empty()) {
        let fields: Vec<&str> = line.split(':').collect();
        let [name, _pw, uid, gid, _gecos, home, shell] = fields[..] else {
            return Err(malformed(PASSWD));
        };
        if name.is_empty() {
            return Err(malformed(PASSWD));
        }
        out.push(PasswdEntry {
            name: name.to_owned(),
            uid: uid.parse().map_err(|_| malformed(PASSWD))?,
            gid: gid.parse().map_err(|_| malformed(PASSWD))?,
            home: home.to_owned(),
            shell: shell.to_owned(),
        });
    }
    Ok(out)
}

/// Parses `/etc/group` (or `getent group` output): four `:`-separated fields per line, a numeric gid and a
/// comma-separated member list.
pub(crate) fn parse_group(text: &str) -> Result<Vec<GroupEntry>, AccountError> {
    let mut out = Vec::new();
    for line in text.lines().filter(|l| !l.is_empty()) {
        let fields: Vec<&str> = line.split(':').collect();
        let [name, _pw, gid, members] = fields[..] else {
            return Err(malformed(GROUP));
        };
        if name.is_empty() {
            return Err(malformed(GROUP));
        }
        out.push(GroupEntry {
            name: name.to_owned(),
            gid: gid.parse().map_err(|_| malformed(GROUP))?,
            members: members
                .split(',')
                .filter(|m| !m.is_empty())
                .map(str::to_owned)
                .collect(),
        });
    }
    Ok(out)
}

/// The one entry named `name`: missing and duplicate are refusals.
fn one<'a, T>(
    entries: &'a [T],
    name: &'static str,
    key: impl Fn(&T) -> &str,
    missing: &'static str,
) -> Result<&'a T, AccountError> {
    let mut found = entries.iter().filter(|e| key(e) == name);
    let first = found
        .next()
        .ok_or_else(|| AccountError::new(missing, name))?;
    if found.next().is_some() {
        return Err(AccountError::new("account_duplicate", name));
    }
    Ok(first)
}

/// A provider service account (S1.18 slice 2a, nv-stx-59's ruling (a)): `user` must be in `/etc/passwd` and `group` in
/// `/etc/group`, each exactly once, and neither the user's uid, the user's primary gid nor the group's gid may be 0.
/// Returns `(uid, gid)`.
pub(crate) fn service_account(
    passwd: &[PasswdEntry],
    group: &[GroupEntry],
    user: &'static str,
    group_name: &'static str,
) -> Result<(u32, u32), AccountError> {
    let u = one(passwd, user, |e| e.name.as_str(), "service_user_missing")?;
    let g = one(
        group,
        group_name,
        |e| e.name.as_str(),
        "service_group_missing",
    )?;
    if u.uid == 0 {
        return Err(AccountError::new("service_user_uid_zero", user).uid(0));
    }
    // the user's primary gid too: systemd's initgroups() would add it as a supplementary group
    if g.gid == 0 || u.gid == 0 {
        return Err(AccountError::new("service_group_gid_zero", group_name).gid(0));
    }
    Ok((u.uid, g.gid))
}

/// The SEAM-19 §3.6 account checks, on the parsed files. Returns the agent's uid and gid.
pub(crate) fn check(
    passwd: &[PasswdEntry],
    group: &[GroupEntry],
) -> Result<AgentIds, AccountError> {
    let agent = one(
        passwd,
        AGENT_ACCOUNT,
        |e| e.name.as_str(),
        "account_missing",
    )?;
    if agent.uid == 0 {
        return Err(AccountError::new("account_uid_zero", AGENT_ACCOUNT).uid(0));
    }
    let in_worker_range = WORKER_UID_RANGES
        .iter()
        .any(|&(base, n)| agent.uid >= base && agent.uid - base < n);
    if agent.uid >= SYSTEM_UID_LIMIT || in_worker_range {
        return Err(AccountError::new("account_uid_range", AGENT_ACCOUNT).uid(agent.uid));
    }
    if passwd
        .iter()
        .any(|e| e.uid == agent.uid && e.name != AGENT_ACCOUNT)
    {
        return Err(AccountError::new("account_uid_shared", AGENT_ACCOUNT).uid(agent.uid));
    }
    let own = one(
        group,
        AGENT_ACCOUNT,
        |e| e.name.as_str(),
        "account_group_missing",
    )?;
    if agent.gid == 0 || own.gid == 0 {
        return Err(AccountError::new("account_gid_zero", AGENT_ACCOUNT).gid(0));
    }
    if agent.gid != own.gid {
        return Err(AccountError::new("account_gid_mismatch", AGENT_ACCOUNT).gid(agent.gid));
    }
    if !NOLOGIN_SHELLS.contains(&agent.shell.as_str()) {
        return Err(AccountError::new("account_shell", AGENT_ACCOUNT));
    }
    for name in AGENT_GROUPS {
        let g = one(group, name, |e| e.name.as_str(), "account_group_missing")?;
        if g.gid == 0 {
            return Err(AccountError::new("account_group_gid_zero", name).gid(0));
        }
        if !g.members.iter().any(|m| m == AGENT_ACCOUNT) {
            return Err(AccountError::new("account_member_missing", name).gid(g.gid));
        }
    }
    // INV-DEP-66 prepare: only the agent may hold group nvstx-agent, so only it can write the 0770 queues
    if !own.members.is_empty() {
        return Err(AccountError::new("account_extra_member", AGENT_ACCOUNT).gid(own.gid));
    }
    // a second group entry with the agent group's gid would let its members hold that gid too
    if group
        .iter()
        .any(|e| e.gid == own.gid && e.name != AGENT_ACCOUNT)
    {
        return Err(AccountError::new("account_gid_shared", AGENT_ACCOUNT).gid(own.gid));
    }
    if let Some(other) = passwd
        .iter()
        .find(|e| e.gid == own.gid && e.name != AGENT_ACCOUNT)
    {
        return Err(AccountError::new("account_primary_member", AGENT_ACCOUNT).uid(other.uid));
    }
    Ok(AgentIds {
        uid: agent.uid,
        gid: own.gid,
    })
}

fn mismatch(account: &'static str) -> AccountError {
    AccountError::new("account_getent_mismatch", account)
}

/// `getent passwd nvstx-agent` must give exactly the files' entry (uid, gid, home, shell).
pub(crate) fn cross_check_passwd(files: &[PasswdEntry], stdout: &[u8]) -> Result<(), AccountError> {
    let text = std::str::from_utf8(stdout).map_err(|_| mismatch(AGENT_ACCOUNT))?;
    let nss = parse_passwd(text).map_err(|_| mismatch(AGENT_ACCOUNT))?;
    let want = one(files, AGENT_ACCOUNT, |e| e.name.as_str(), "account_missing")?;
    let got = one(
        &nss,
        AGENT_ACCOUNT,
        |e| e.name.as_str(),
        "account_getent_mismatch",
    )
    .map_err(|_| mismatch(AGENT_ACCOUNT))?;
    if nss.len() != 1 || got != want {
        return Err(mismatch(AGENT_ACCOUNT));
    }
    Ok(())
}

/// `getent group nvstx-agent nvstx-admin nvstx-recovery nvstx-mdadmin nvstx-svcadmit` must give exactly the files'
/// five entries (gid and member set).
pub(crate) fn cross_check_group(files: &[GroupEntry], stdout: &[u8]) -> Result<(), AccountError> {
    let text = std::str::from_utf8(stdout).map_err(|_| mismatch(AGENT_ACCOUNT))?;
    let nss = parse_group(text).map_err(|_| mismatch(AGENT_ACCOUNT))?;
    let names = std::iter::once(AGENT_ACCOUNT).chain(AGENT_GROUPS);
    if nss.len() != names.clone().count() {
        return Err(mismatch(AGENT_ACCOUNT));
    }
    for name in names {
        let want = one(files, name, |e| e.name.as_str(), "account_group_missing")?;
        let got = one(&nss, name, |e| e.name.as_str(), "account_getent_mismatch")
            .map_err(|_| mismatch(name))?;
        let sorted = |g: &GroupEntry| {
            let mut m = g.members.clone();
            m.sort();
            m
        };
        if got.gid != want.gid || sorted(got) != sorted(want) {
            return Err(mismatch(name));
        }
    }
    Ok(())
}
