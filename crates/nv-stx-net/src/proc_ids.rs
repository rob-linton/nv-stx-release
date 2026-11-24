//! The one reader of this process's uids for an "owned by this process" check (SEAM-13 §3.5 item 1, INV-ID-58).
//!
//! Every first-party check that a file or a peer belongs to this process takes its ids from here: the key store
//! (`nv_stx_identity::keystore`, through its SEAM-13 names `check_owned_by_process` and `check_uid_is_process`),
//! nv-stx-lb's bed key files, admission files and storage session `SO_PEERCRED` check (`session::check_peer`), this
//! crate's bed file identity (`tls::bed_file`),
//! nv-stx-storage's bed key files and its acceptor's `SO_PEERCRED` check, and CP-019's bed source key files
//! (`bed_source::check_owner`). SEAM-01 CT-WS-64 (`cargo xtask
//! check-layers`) refuses another raw reader in product code: this file is the only one that may name the two `/proc` paths and the `Uid:` key. It lives in
//! nv-stx-net for layering: nv-stx-identity → nv-stx-net is an allowed same-layer edge, and the reverse would close a
//! cycle.
//!
//! - [`current`] reads the effective uid (field 2 of the `Uid:` line of `/proc/self/status`) and the kernel overflow
//!   uid (`/proc/sys/kernel/overflowuid`), and fails closed when either cannot be read or parsed.
//! - [`owner_rule`] (pure) refuses first when the effective uid IS the overflow uid ([`OwnerRefusal::Unmapped`]), then
//!   when the owner is another uid ([`OwnerRefusal::NotOwner`]). `SO_PEERCRED` uses it with the peer's uid as `owner`.
//! - [`peer_uid_allowed`] (pure) is its allow-list form for a listener whose peers are other accounts (nv-stx-kms's
//!   `kms.local`): the unmapped view first ([`PeerRefusal::Unmapped`]), then a peer whose uid is the overflow uid
//!   ([`PeerRefusal::UnmappedPeer`]), then a uid off the list ([`PeerRefusal::NotAllowed`]).
//! - [`account_uid`] (pure) and [`read_account_uid`] (`/etc/passwd`, no NSS) give a SEAM-19 service account's uid
//!   for that list, failing closed on a malformed, missing or ambiguous entry ([`AccountRefusal`]).
//!
//! Why the overflow comparison: in a user namespace with no uid map, every owner the kernel reports, root's and this
//! process's own included, reads as the overflow uid (measured under `unshare -U` on kernel 7.0: `Uid: 65534 65534
//! 65534 65534`, no `uid_map` line, `/etc/passwd` owned by 65534; nv-stx8's aarch64 runner showed the same), so an
//! "owner == me" comparison alone passes for anyone's file. Why `Uid:` field 2 and never the owner of a `/proc` path:
//! measured on kernel 7.0 with `stat -L`, which follows the `/proc/self` link as `std::fs::metadata` does,
//! `/proc/self` keeps the effective uid as its owner even for a non-dumpable process, `/proc/self/status` turns
//! root-owned for a non-dumpable process, and in an unmapped user namespace both read as 65534. Neither owner is used:
//! the effective uid comes from field 2 of the `Uid:` line. The filesystem uid that file access uses equals the
//! effective uid unless `setfsuid` is called, which nv-stx never does.
//!
//! No public bypass: [`ProcessIds`] is plain data, and every consumer takes its own view through [`current`] (a test
//! view stays crate-private in the consumer). `parse` is crate-private, and CT-WS-64 refuses a `ProcessIds` struct
//! literal in product code outside this file.
//!
//! SEAM-12 §3.19 (0.6) lists this module: `ProcessIds`, `parse` and `owner_rule` are pure, and `current` reads the two
//! `/proc` files; the rule and its text are SEAM-13's.

use core::fmt;

/// The status file whose `Uid:` line gives the effective uid.
const STATUS: &str = "/proc/self/status";

/// What an unmapped uid reads as in this kernel.
const OVERFLOWUID: &str = "/proc/sys/kernel/overflowuid";

/// The ids an ownership check needs: this process's effective uid and the kernel's overflow uid.
///
/// Plain data: a value grants nothing by itself, since each consumer takes its own through [`current`]. Tests build
/// simulated views (an unmapped namespace is `euid == overflow`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessIds {
    /// The effective uid (field 2 of the `Uid:` line).
    pub euid: u32,
    /// `/proc/sys/kernel/overflowuid`.
    pub overflow: u32,
}

/// Why the ids could not be read. Every case is a refusal (fail closed); each consumer maps it onto its own error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProcIdsError {
    /// `/proc/self/status` could not be read.
    StatusUnreadable,
    /// No single `Uid:` line with four numeric fields.
    StatusMalformed,
    /// `/proc/sys/kernel/overflowuid` could not be read.
    OverflowUnreadable,
    /// The overflow uid is empty or not a decimal `u32`.
    OverflowMalformed,
}

impl fmt::Display for ProcIdsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ProcIdsError::StatusUnreadable => "/proc/self/status is unreadable",
            ProcIdsError::StatusMalformed => "no single well-formed Uid: line in /proc/self/status",
            ProcIdsError::OverflowUnreadable => "/proc/sys/kernel/overflowuid is unreadable",
            ProcIdsError::OverflowMalformed => "malformed /proc/sys/kernel/overflowuid",
        })
    }
}

impl std::error::Error for ProcIdsError {}

/// Why [`owner_rule`] refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum OwnerRefusal {
    /// The effective uid is the overflow uid: this process runs in a user namespace that does not map it, where every
    /// owner reads as that uid, so ownership cannot be established.
    Unmapped,
    /// The owner is not this process's effective uid.
    NotOwner,
}

impl fmt::Display for OwnerRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            OwnerRefusal::Unmapped => {
                "the process uid is the overflow uid (an unmapped user namespace)"
            }
            OwnerRefusal::NotOwner => "not owned by the process uid",
        })
    }
}

impl std::error::Error for OwnerRefusal {}

/// A decimal `u32` with no sign, no space and at least one digit.
fn decimal(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// The pure half of [`current`]: `status` is the text of `/proc/self/status`, `overflow` that of
/// `/proc/sys/kernel/overflowuid`. It does not judge `euid == overflow`; that is [`owner_rule`]'s.
pub(crate) fn parse(status: &str, overflow: &str) -> Result<ProcessIds, ProcIdsError> {
    // SEAM-13 INV-ID-58: the effective uid is field 2 of the one Uid: line (real, effective, saved, filesystem)
    let mut uid_lines = status.lines().filter_map(|l| l.strip_prefix("Uid:"));
    let (Some(uids), None) = (uid_lines.next(), uid_lines.next()) else {
        return Err(ProcIdsError::StatusMalformed);
    };
    let fields: Vec<&str> = uids.split_whitespace().collect();
    // All four fields must be decimal, not only the one taken: a line that is not the kernel's format is refused.
    let euid = match fields.as_slice() {
        [real, effective, saved, filesystem]
            if [real, saved, filesystem]
                .iter()
                .all(|f| decimal(f).is_some()) =>
        {
            decimal(effective)
        }
        _ => None,
    }
    .ok_or(ProcIdsError::StatusMalformed)?;
    let overflow = decimal(overflow.trim()).ok_or(ProcIdsError::OverflowMalformed)?;
    Ok(ProcessIds { euid, overflow })
}

/// This process's ids, read from `/proc/self/status` and `/proc/sys/kernel/overflowuid`.
///
/// # Errors
/// [`ProcIdsError`] when either file cannot be read or parsed: the caller refuses (fails closed), never assumes.
pub fn current() -> Result<ProcessIds, ProcIdsError> {
    // SEAM-13 INV-ID-58: an unreadable or malformed source is a refusal, never a default uid
    let status = std::fs::read_to_string(STATUS).map_err(|_| ProcIdsError::StatusUnreadable)?;
    let overflow =
        std::fs::read_to_string(OVERFLOWUID).map_err(|_| ProcIdsError::OverflowUnreadable)?;
    parse(&status, &overflow)
}

/// The pure half of [`current_umask`]: the one `Umask:` line of `/proc/self/status` text, octal, at most `0o777`.
pub(crate) fn parse_umask(status: &str) -> Result<u32, ProcIdsError> {
    let mut lines = status.lines().filter_map(|l| l.strip_prefix("Umask:"));
    let (Some(value), None) = (lines.next(), lines.next()) else {
        return Err(ProcIdsError::StatusMalformed);
    };
    let value = value.trim();
    if value.is_empty() || !value.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return Err(ProcIdsError::StatusMalformed);
    }
    u32::from_str_radix(value, 8)
        .ok()
        .filter(|m| *m <= 0o777)
        .ok_or(ProcIdsError::StatusMalformed)
}

/// This process's umask, from the `Umask:` line of `/proc/self/status` (q192 G5 PR1: CP-014's pool adoption refuses
/// before any write a umask that masks the owner bits). Read here because this file is the one product reader of
/// `/proc/self/status` (CT-WS-64); there is no umask getter that does not set it.
///
/// # Errors
/// [`ProcIdsError::StatusUnreadable`] or [`ProcIdsError::StatusMalformed`]: the caller refuses, never assumes.
pub fn current_umask() -> Result<u32, ProcIdsError> {
    let status = std::fs::read_to_string(STATUS).map_err(|_| ProcIdsError::StatusUnreadable)?;
    parse_umask(&status)
}

/// Whether `owner` (a file's owner, or a peer's uid from `SO_PEERCRED`) is this process, under `ids`.
///
/// # Errors
/// [`OwnerRefusal::Unmapped`] when `ids.euid == ids.overflow` (checked first, whatever the owner);
/// [`OwnerRefusal::NotOwner`] when `owner != ids.euid`.
pub fn owner_rule(owner: u32, ids: ProcessIds) -> Result<(), OwnerRefusal> {
    // SEAM-13 INV-ID-58: where every owner reads as the overflow uid, no owner comparison means anything
    if ids.euid == ids.overflow {
        return Err(OwnerRefusal::Unmapped);
    }
    if owner != ids.euid {
        return Err(OwnerRefusal::NotOwner);
    }
    Ok(())
}

/// Why [`peer_uid_allowed`] refused a peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PeerRefusal {
    /// This process's effective uid is the overflow uid (an unmapped user namespace): every peer's uid reads as that
    /// uid, so no peer can be told apart.
    Unmapped,
    /// The peer's uid is the overflow uid: its account is not mapped into this namespace, so the uid names no account.
    UnmappedPeer,
    /// The peer's uid is not on the allow-list.
    NotAllowed,
}

impl fmt::Display for PeerRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PeerRefusal::Unmapped => {
                "the process uid is the overflow uid (an unmapped user namespace)"
            }
            PeerRefusal::UnmappedPeer => "the peer uid is the overflow uid (an unmapped account)",
            PeerRefusal::NotAllowed => "the peer uid is not an admitted account",
        })
    }
}

impl std::error::Error for PeerRefusal {}

/// Whether `peer_uid` (a peer's uid from the sealed `SO_PEERCRED` credential) is one of the `allowed` accounts, under
/// `ids`: the allow-list form of [`owner_rule`], for a listener whose clients run as other accounts than the binder
/// (the colocated development KMS's `kms.local`, whose clients are the admitted lb and storage accounts).
///
/// # Errors
/// [`PeerRefusal::Unmapped`] when `ids.euid == ids.overflow` (checked first, whatever the list holds);
/// [`PeerRefusal::UnmappedPeer`] when `peer_uid` is the overflow uid, even if the list names it;
/// [`PeerRefusal::NotAllowed`] when `peer_uid` is not in `allowed`.
pub fn peer_uid_allowed(
    peer_uid: u32,
    allowed: &[u32],
    ids: ProcessIds,
) -> Result<(), PeerRefusal> {
    // SEAM-13 INV-ID-58: where every uid reads as the overflow uid, no uid comparison means anything
    if ids.euid == ids.overflow {
        return Err(PeerRefusal::Unmapped);
    }
    // an unmapped peer's uid is the overflow uid whoever it is, so it never matches an account
    if peer_uid == ids.overflow {
        return Err(PeerRefusal::UnmappedPeer);
    }
    if !allowed.contains(&peer_uid) {
        return Err(PeerRefusal::NotAllowed);
    }
    Ok(())
}

/// The account database [`read_account_uid`] reads. No NSS: a SEAM-19 §3.3 service account is a local account,
/// declared by its release's `sysusers.d` fragment, as `bind::read_group_gid` reads `/etc/group`. It sits here, beside
/// [`peer_uid_allowed`] whose list it fills, not in `bind`: it judges a peer, never a bind (`NetError` is the bind
/// refusal set, each a `NET_BIND_*` code).
const PASSWD: &str = "/etc/passwd";

/// Why [`account_uid`] gave no uid for an account. Every case is a refusal (fail closed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AccountRefusal {
    /// The account database could not be read whole.
    Unreadable,
    /// A line is not seven `:` fields with a non-empty name and a decimal `u32` uid: the file is not trusted for any
    /// name.
    Malformed,
    /// No entry names the account.
    Absent,
    /// The name is listed twice, or another name shares its uid: a peer with that uid is not told apart from the
    /// other account.
    Ambiguous,
    /// The uid is 0 (root is never a service account, SEAM-19 §3.3) or 4294967295 (no uid).
    Reserved,
}

impl fmt::Display for AccountRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            AccountRefusal::Unreadable => "/etc/passwd is unreadable",
            AccountRefusal::Malformed => "/etc/passwd holds a malformed line",
            AccountRefusal::Absent => "the account is not in /etc/passwd",
            AccountRefusal::Ambiguous => {
                "the account is listed twice, or another account shares its uid"
            }
            AccountRefusal::Reserved => "the account's uid is 0 or 4294967295",
        })
    }
}

impl std::error::Error for AccountRefusal {}

/// The uid of account `name` in `etc_passwd`, the text of `/etc/passwd`: the one allowed peer uid of a local session
/// whose peer runs as another SEAM-19 service account ([`peer_uid_allowed`]'s list; nv-stx-lb's product storage
/// session, SEAM-09 OD-TR-05 "distinct service uids").
///
/// # Errors
/// [`AccountRefusal::Malformed`] for any malformed line (checked over the whole file, whatever line names `name`);
/// [`AccountRefusal::Absent`] when no entry names `name` (or `name` is empty); [`AccountRefusal::Ambiguous`] when
/// `name` is listed twice or its uid is also another name's; [`AccountRefusal::Reserved`] for uid 0 or 4294967295.
pub fn account_uid(etc_passwd: &str, name: &str) -> Result<u32, AccountRefusal> {
    let mut entries: Vec<(&str, u32)> = Vec::new();
    for line in etc_passwd.lines() {
        if line.is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split(':').collect();
        let [n, _, uid, _, _, _, _] = f.as_slice() else {
            return Err(AccountRefusal::Malformed);
        };
        let uid = decimal(uid).ok_or(AccountRefusal::Malformed)?;
        if n.is_empty() {
            return Err(AccountRefusal::Malformed);
        }
        entries.push((n, uid));
    }
    if name.is_empty() {
        return Err(AccountRefusal::Absent);
    }
    let mut named = entries.iter().filter(|(n, _)| *n == name);
    let uid = match (named.next(), named.next()) {
        (None, _) => return Err(AccountRefusal::Absent),
        (Some(_), Some(_)) => return Err(AccountRefusal::Ambiguous),
        (Some((_, uid)), None) => *uid,
    };
    if uid == 0 || uid == u32::MAX {
        return Err(AccountRefusal::Reserved);
    }
    // a uid two names share would admit the other account's process as this one
    if entries.iter().any(|(n, u)| *u == uid && *n != name) {
        return Err(AccountRefusal::Ambiguous);
    }
    Ok(uid)
}

/// [`account_uid`] over this host's `/etc/passwd`.
///
/// # Errors
/// [`AccountRefusal::Unreadable`] when the file cannot be read, else [`account_uid`]'s refusal.
pub fn read_account_uid(name: &str) -> Result<u32, AccountRefusal> {
    let text = std::fs::read_to_string(PASSWD).map_err(|_| AccountRefusal::Unreadable)?;
    account_uid(&text, name)
}

/// SEAM-13 CT-ID-68 (0.24; INV-ID-58): the reader and the rule, both halves. The parse table and the owner rule are
/// pure, so they hold in every environment; one test checks [`current`] against two independent oracles
/// (`/proc/self/uid_map`, and the owner the kernel reports for a file this test creates).
#[cfg(test)]
mod ct_id_68 {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    const fn ids(euid: u32, overflow: u32) -> ProcessIds {
        ProcessIds { euid, overflow }
    }

    /// q192 G5 PR1: `parse_umask` reads the one octal `Umask:` line and refuses what it cannot read (the line moved
    /// here from bed-pool-init's own `/proc/self/status` parse); `current_umask` agrees with an independent oracle,
    /// the mode the kernel gives a file this test creates with 0666.
    #[test]
    fn umask_is_read_from_the_one_status_reader_and_fails_closed() {
        let text = "Name:\tx\nUmask:\t0022\nState:\tR\nUid:\t1\t2\t3\t4\n";
        assert_eq!(parse_umask(text), Ok(0o022));
        assert_eq!(parse_umask("Umask:\t0077\n"), Ok(0o077));
        for (status, what) in [
            ("Uid:\t1\t2\t3\t4\n", "no Umask line"),
            ("Umask:\t\n", "empty"),
            ("Umask:\t0089\n", "not octal"),
            ("Umask:\t+022\n", "signed"),
            ("Umask:\t01000\n", "above 0777"),
            ("Umask:\t0022\nUmask:\t0022\n", "repeated"),
        ] {
            assert_eq!(
                parse_umask(status),
                Err(ProcIdsError::StatusMalformed),
                "{what}"
            );
        }
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let um = current_umask().unwrap();
        let p = std::env::temp_dir().join(format!("nvstx-umask-{}", std::process::id()));
        let _ = std::fs::remove_file(&p);
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o666)
            .open(&p)
            .unwrap();
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        let _ = std::fs::remove_file(&p);
        assert_eq!(mode, 0o666 & !um, "umask {um:04o}");
    }

    /// `parse` takes the effective uid (the second `Uid:` field), and refuses what it cannot read.
    #[test]
    fn ct_id_68_parse_reads_the_effective_uid_and_fails_closed() {
        let p = parse(
            "Name:\tx\nUid:\t1000\t2000\t3000\t4000\nGid:\t1\t1\t1\t1\n",
            "65534\n",
        )
        .unwrap();
        assert_eq!(p, ids(2000, 65_534));
        for (status, overflow, want, what) in [
            (
                "Name:\tx\n",
                "65534",
                ProcIdsError::StatusMalformed,
                "no Uid line",
            ),
            (
                "Uid:\t1000\t2000\n",
                "65534",
                ProcIdsError::StatusMalformed,
                "short Uid line",
            ),
            (
                "Uid:\t1000\tx\t3000\t4000\n",
                "65534",
                ProcIdsError::StatusMalformed,
                "non-numeric euid",
            ),
            (
                "Uid:\t1000\t2000\tx\t4000\n",
                "65534",
                ProcIdsError::StatusMalformed,
                "non-numeric field 3 (saved uid)",
            ),
            (
                "Uid:\t1000\t+2000\t3000\t4000\n",
                "65534",
                ProcIdsError::StatusMalformed,
                "signed euid",
            ),
            (
                "Uid:\t1\t2\t3\t4\nUid:\t1\t2\t3\t4\n",
                "65534",
                ProcIdsError::StatusMalformed,
                "two Uid lines",
            ),
            (
                "Uid:\t1000\t2000\t3000\t4000\n",
                "",
                ProcIdsError::OverflowMalformed,
                "empty overflowuid",
            ),
            (
                "Uid:\t1000\t2000\t3000\t4000\n",
                "-1",
                ProcIdsError::OverflowMalformed,
                "malformed overflowuid",
            ),
            (
                "Uid:\t1000\t2000\t3000\t4000\n",
                "garbage",
                ProcIdsError::OverflowMalformed,
                "non-numeric overflowuid",
            ),
        ] {
            assert_eq!(parse(status, overflow), Err(want), "{what}");
        }
        // PRESERVE, the neighbour of the field-3 DENY: the same line with field 3 numeric parses.
        assert_eq!(
            parse("Uid:\t1000\t2000\t3000\t4000\n", "65534"),
            Ok(ids(2000, 65_534))
        );
        // The unmapped view parses (it is a fact, not a format error); owner_rule is what refuses it.
        let unmapped = parse("Uid:\t65534\t65534\t65534\t65534\n", "65534").unwrap();
        assert_eq!(unmapped, ids(65_534, 65_534));
        assert_eq!(owner_rule(65_534, unmapped), Err(OwnerRefusal::Unmapped));
    }

    /// The owner rule, both halves (the XO's two cases: the process uid is the overflow uid; a file's owner reads as
    /// the overflow uid in a mapped namespace).
    #[test]
    fn ct_id_68_the_owner_rule() {
        // DENY: unmapped, whatever the owner (root's file reads as 65534 there, as does our own); checked first
        for owner in [65_534, 0, 1000] {
            assert_eq!(
                owner_rule(owner, ids(65_534, 65_534)),
                Err(OwnerRefusal::Unmapped),
                "owner {owner}"
            );
        }
        // DENY: mapped, but not ours (root's, or an owner that reads as the overflow uid)
        for owner in [0, 65_534] {
            assert_eq!(
                owner_rule(owner, ids(1000, 65_534)),
                Err(OwnerRefusal::NotOwner),
                "owner {owner}"
            );
        }
        // PRESERVE: mapped and ours
        assert_eq!(owner_rule(1000, ids(1000, 65_534)), Ok(()));
    }

    /// `account_uid`, the allow-list's account lookup (nv-stx-lb's storage peer, SEAM-09 OD-TR-05). ALLOW: a
    /// well-formed unique entry gives its uid. DENY: a missing or empty name, a name listed twice, a uid another name
    /// shares, uid 0 and 4294967295, and any malformed line anywhere in the file (it is then trusted for no name).
    #[test]
    fn account_uid_fails_closed() {
        let good = "root:x:0:0:root:/root:/bin/sh\n\
                    nvstx-lb:x:991:991:nv-stx lb:/var/lib/nv-stx/lb:/usr/sbin/nologin\n\
                    \n\
                    nvstx-storage:x:992:992:nv-stx storage:/var/lib/nv-stx/storage:/usr/sbin/nologin\n";
        // ALLOW
        assert_eq!(account_uid(good, "nvstx-storage"), Ok(992));
        assert_eq!(account_uid(good, "nvstx-lb"), Ok(991));
        // DENY
        let storage = "nvstx-storage:x:992:992::/:/bin/false";
        for (text, name, want) in [
            (good, "nvstx-kms", AccountRefusal::Absent),
            (good, "", AccountRefusal::Absent),
            (good, "root", AccountRefusal::Reserved),
            (
                &format!("{storage}\nnvstx-storage:x:993:993::/:/bin/false")[..],
                "nvstx-storage",
                AccountRefusal::Ambiguous,
            ),
            (
                &format!("{storage}\nintruder:x:992:992::/:/bin/sh")[..],
                "nvstx-storage",
                AccountRefusal::Ambiguous,
            ),
            (
                "nvstx-storage:x:4294967295:1::/:/bin/false",
                "nvstx-storage",
                AccountRefusal::Reserved,
            ),
            // malformed: six fields, a signed, empty or overlong uid, an empty name, a comment or NIS line
            (
                &format!("{storage}\nx:x:1:1::/")[..],
                "nvstx-storage",
                AccountRefusal::Malformed,
            ),
            (
                &format!("{storage}\nx:x:+7:1::/:/bin/sh")[..],
                "nvstx-storage",
                AccountRefusal::Malformed,
            ),
            (
                &format!("{storage}\nx:x::1::/:/bin/sh")[..],
                "nvstx-storage",
                AccountRefusal::Malformed,
            ),
            (
                &format!("{storage}\nx:x:4294967296:1::/:/bin/sh")[..],
                "nvstx-storage",
                AccountRefusal::Malformed,
            ),
            (
                &format!("{storage}\n:x:7:1::/:/bin/sh")[..],
                "nvstx-storage",
                AccountRefusal::Malformed,
            ),
            (
                &format!("# accounts\n{storage}")[..],
                "nvstx-storage",
                AccountRefusal::Malformed,
            ),
            (
                &format!("{storage}\n+::::::")[..],
                "nvstx-storage",
                AccountRefusal::Malformed,
            ),
        ] {
            assert_eq!(account_uid(text, name), Err(want), "{name}: {text:?}");
        }
    }

    /// The allow-list rule of `kms.local` (WP-D3-14 PR-B), both halves: the unmapped view first, whatever the list;
    /// then an unmapped peer, even when listed; then a uid off the list. A uid on the list is admitted.
    #[test]
    fn peer_uid_allowed_both_halves() {
        let admitted = [1001, 1002];
        // DENY: unmapped view, whatever the peer (on the list, off it, the overflow uid) and whatever the list holds
        for (peer, list) in [
            (1001, &admitted[..]),
            (4242, &admitted[..]),
            (65_534, &[65_534][..]),
        ] {
            assert_eq!(
                peer_uid_allowed(peer, list, ids(65_534, 65_534)),
                Err(PeerRefusal::Unmapped),
                "peer {peer}"
            );
        }
        // DENY: an unmapped peer, even when the list names the overflow uid
        assert_eq!(
            peer_uid_allowed(65_534, &[1001, 65_534], ids(1000, 65_534)),
            Err(PeerRefusal::UnmappedPeer)
        );
        // DENY: off the list, including this process's own uid and root, and anything against an empty list
        for peer in [1000, 0, 1003] {
            assert_eq!(
                peer_uid_allowed(peer, &admitted, ids(1000, 65_534)),
                Err(PeerRefusal::NotAllowed),
                "peer {peer}"
            );
        }
        assert_eq!(
            peer_uid_allowed(1001, &[], ids(1000, 65_534)),
            Err(PeerRefusal::NotAllowed)
        );
        // PRESERVE: every listed uid, under a mapped view
        for peer in admitted {
            assert_eq!(
                peer_uid_allowed(peer, &admitted, ids(1000, 65_534)),
                Ok(()),
                "peer {peer}"
            );
        }
    }

    /// `current` against independent oracles. Both files are readable in every environment this runs in, so
    /// `current` succeeds. With `/proc/self/uid_map` empty (an unmapped user namespace) the effective uid is the
    /// overflow uid and the rule refuses any owner; with a map, the owner the kernel reports for a file this test just
    /// created (its fsuid, read by `stat`, not through the status file) is accepted.
    #[test]
    fn ct_id_68_current_agrees_with_the_environment() {
        use std::os::unix::fs::MetadataExt;
        let unmapped_ns = std::fs::read_to_string("/proc/self/uid_map")
            .expect("harness: /proc/self/uid_map")
            .trim()
            .is_empty();
        let now = current().expect("harness: both /proc files are readable");
        assert_eq!(now.euid == now.overflow, unmapped_ns, "{now:?}");
        let f = std::env::temp_dir().join(format!("nvstx-ct-id-68-{}", std::process::id()));
        let _ = std::fs::remove_file(&f);
        std::fs::write(&f, b"x").expect("harness: scratch file");
        let owner = std::fs::metadata(&f).expect("harness: stat").uid();
        let _ = std::fs::remove_file(&f);
        if unmapped_ns {
            assert_eq!(owner_rule(owner, now), Err(OwnerRefusal::Unmapped));
            assert_eq!(owner_rule(0, now), Err(OwnerRefusal::Unmapped));
        } else {
            assert_eq!(owner_rule(owner, now), Ok(()), "own file, {now:?}");
            assert_eq!(
                owner_rule(owner.wrapping_add(1), now),
                Err(OwnerRefusal::NotOwner)
            );
        }
    }
}
