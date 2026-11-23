//! `drain-queue`'s `install_webhook_file` verb (CP-001 / S4.23 T2 (b) P1; operator and XO ruling: webhook CA and key
//! delivery is a product route; XO grant of host-journal type `0x0045`, which is not SEAM-02 ID kind `0x0045`
//! `JobId`). The agent holds no capability and cannot chown, so the one privileged step of a delivery is here.
//!
//! `{service, name, kind, sha256}`, bound to the `0x0045` `WebhookFileDelivery` record at the request's `journal_seq`:
//! 1. the epoch (in `unit_control.rs`, as for `InstallRelease`);
//! 2. the service is `storage` (the parser refuses any other; checked again here) and its account is the one
//!    `core_layout::role_account(nv-stx-storage.service)` names, resolved through `/etc/passwd` and `/etc/group`
//!    (never uid or gid 0);
//! 3. the helper re-reads the host journal itself: the frame at `journal_seq` must be a `0x0045` record of exactly this
//!    name, kind and SHA-256, else refused and nothing is written;
//! 4. the agent's staged copy `var/lib/nv-stx/agent/webhook-staged/<sha256 hex>` is opened beneath each directory's
//!    descriptor with `O_NOFOLLOW` (every directory the agent's and not group- or other-writable, the file a regular
//!    one of the agent's), read to at most the kind's bound, and its SHA-256 and length must equal the record's;
//! 5. `var/lib/nv-stx/services/storage/webhook/` is opened the same way (`services` root's, `storage` the agent's
//!    2750 directory, `webhook` the storage account's and closed to group and other); when absent it is created 0700,
//!    owned by the storage account, and its parent `fsync`ed (the release's tmpfiles fragment creates it on a card);
//! 6. the target `<name>.key` or `<name>-ca.pem`: absent, or a regular file (replaced). A symlink or anything else
//!    there is refused and nothing is followed or written. A regular file of the storage account, 0600, holding exactly
//!    these bytes is success with nothing written (idempotent);
//! 7. otherwise `.tmp-<file>` is created `O_CREAT|O_EXCL|O_NOFOLLOW` beneath the directory's descriptor, owned by the
//!    storage account, 0600, written, `fsync`ed, renamed over the target, and the directory `fsync`ed.
//!
//! Logs and the result carry the name, the kind, the SHA-256 and the length only: never a byte of the content.

use std::io::{Read as _, Write as _};
use std::os::fd::OwnedFd;

use nv_stx_config::core_layout;
use nv_stx_config::helper::{HelperAction, HelperRequest};
use nv_stx_config::webhook_file::{self as wf, WebhookFileDelivery};
use rustix::fs::{
    AtFlags, FileType, Gid, Mode, OFlags, Uid, fchmod, fchown, fstat, fsync, mkdirat, openat,
    renameat, statat, unlinkat,
};
use rustix::io::Errno;
use zeroize::Zeroizing;

use crate::accounts::{self, AgentIds};
use crate::install::{Owners, dir_at, state_dir};
use crate::queue::{Refusal, errno};
use crate::unit_control::{Host, JournalSource, account_files};

/// The prefix of the temporary file a write goes through; a destination name never starts with `.`.
const TMP_PREFIX: &str = ".tmp-";

fn file_flags() -> OFlags {
    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC
}

fn dir_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

/// A symlink or a non-directory where a directory is named is a refusal, never followed.
fn dir_err(what: &str, e: Errno) -> Refusal {
    match e {
        Errno::LOOP | Errno::NOTDIR => Refusal::refused(format!(
            "{what} is not a directory reached without a symlink"
        )),
        Errno::NOENT => Refusal::refused(format!("{what} is missing")),
        e => errno(what, e),
    }
}

/// Step 2 (module doc): the storage role account's uid and gid.
fn storage_account(h: &Host) -> Result<(u32, u32), Refusal> {
    // SEAM-19 INV-DEP-34: the account comes from the compiled table, never from the request
    let row = core_layout::role_account(wf::STORAGE_UNIT)
        .ok_or_else(|| Refusal::refused("the storage role has no account in the compiled table"))?;
    let (passwd, groups) = account_files(&h.root, h.root_uid)?;
    accounts::service_account(&passwd, &groups, row.account, row.account).map_err(|e| {
        Refusal::refused(format!(
            "the storage account {} is not usable: {}",
            row.account, e.rule
        ))
    })
}

/// Step 3 (module doc): the `0x0045` record at `journal_seq` is exactly this delivery.
fn bound(
    req: &HelperRequest,
    name: &str,
    kind: wf::WebhookFileKind,
    sha256: &[u8; 32],
    journal: &mut dyn JournalSource,
) -> Result<WebhookFileDelivery, Refusal> {
    let seq = req.journal_seq;
    let Some(rec) = journal.webhook_delivery_at(seq)? else {
        return Err(Refusal::refused(format!(
            "journal_seq {seq} names no host-journal type 0x0045 record"
        )));
    };
    if rec.name != name || rec.kind != kind || &rec.sha256 != sha256 {
        return Err(Refusal::refused(format!(
            "the 0x0045 record at journal_seq {seq} is not this name, kind and sha256"
        )));
    }
    rec.validate()
        .map_err(|_| Refusal::refused("the bound 0x0045 record is out of its rules"))?;
    Ok(rec)
}

/// Reads at most `max` bytes of the regular file `fd` (one more shows an excess) into a buffer zeroed on drop.
fn read_bounded(fd: OwnedFd, max: usize, what: &str) -> Result<Zeroizing<Vec<u8>>, Refusal> {
    let cap = max.saturating_add(1);
    let mut buf = Zeroizing::new(Vec::with_capacity(cap));
    std::fs::File::from(fd)
        .take(u64::try_from(cap).unwrap_or(u64::MAX))
        .read_to_end(&mut buf)
        .map_err(|e| Refusal::transient(format!("{what}: {e}")))?;
    Ok(buf)
}

/// Step 4 (module doc): the staged copy, checked against the record.
fn staged(
    state: &OwnedFd,
    agent: &AgentIds,
    rec: &WebhookFileDelivery,
) -> Result<Zeroizing<Vec<u8>>, Refusal> {
    let agent_dir = dir_at(state, "agent", agent.uid)?;
    let dir = dir_at(&agent_dir, wf::STAGED_LEAF, agent.uid)?;
    let leaf = rec.sha256_hex();
    let shown = format!("{}/{leaf}", wf::STAGED_LEAF);
    let fd = openat(&dir, leaf.as_str(), file_flags(), Mode::empty()).map_err(|e| match e {
        Errno::LOOP => Refusal::refused(format!("{shown} is a symlink")),
        Errno::NOENT => Refusal::refused(format!("{shown} is missing")),
        e => errno(&shown, e),
    })?;
    let st = fstat(&fd).map_err(|e| errno(&shown, e))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
        || st.st_uid != agent.uid
        || st.st_mode & 0o022 != 0
    {
        return Err(Refusal::refused(format!(
            "{shown} is not a regular file of the agent's that only it can write"
        )));
    }
    let (_, hi) = rec.kind.bounds();
    let content = read_bounded(fd, hi, &shown)?;
    let len = u64::try_from(content.len()).unwrap_or(u64::MAX);
    // nothing is written unless the staged bytes are the record's
    if len != rec.bytes || nv_stx_package::sha256(&content) != rec.sha256 {
        return Err(Refusal::refused(format!(
            "{shown} does not hold the bound record's bytes (its SHA-256 or length differs)"
        )));
    }
    Ok(content)
}

/// Step 5 (module doc): the storage service's webhook directory, created 0700 for the storage account when absent.
fn webhook_dir(
    state: &OwnedFd,
    o: &Owners,
    agent: &AgentIds,
    (uid, gid): (u32, u32),
) -> Result<OwnedFd, Refusal> {
    let [services, storage, leaf] = wf::WEBHOOK_COMPONENTS;
    let services = dir_at(state, services, o.root_uid)?;
    // the role's services directory is the agent's (2750, the role's group: core_layout::ROLE_TMPFILES)
    let storage = dir_at(&services, storage, agent.uid)?;
    let created = match mkdirat(&storage, leaf, Mode::from_raw_mode(0o700)) {
        Ok(()) => true,
        Err(Errno::EXIST) => false,
        Err(e) => return Err(errno(wf::WEBHOOK_DIR, e)),
    };
    // a planted symlink or file in place of the directory is refused, never followed or removed
    let fd = openat(&storage, leaf, dir_flags(), Mode::empty())
        .map_err(|e| dir_err(wf::WEBHOOK_DIR, e))?;
    if created {
        fchown(&fd, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid)))
            .map_err(|e| errno(wf::WEBHOOK_DIR, e))?;
        // after the chown, which may clear set-id bits; the setgid parent's bit is not kept
        fchmod(&fd, Mode::from_raw_mode(0o700)).map_err(|e| errno(wf::WEBHOOK_DIR, e))?;
        fsync(&storage).map_err(|e| errno("the parent of the webhook directory", e))?;
    }
    let st = fstat(&fd).map_err(|e| errno(wf::WEBHOOK_DIR, e))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory
        || st.st_uid != uid
        || st.st_mode & 0o077 != 0
    {
        return Err(Refusal::refused(format!(
            "{} is not a directory of the storage account closed to group and other",
            wf::WEBHOOK_DIR
        )));
    }
    Ok(fd)
}

/// Step 6 (module doc): whether the target already holds exactly `content` (owner, mode and bytes).
fn already_installed(
    dir: &OwnedFd,
    file: &str,
    content: &[u8],
    (uid, gid): (u32, u32),
) -> Result<bool, Refusal> {
    let st = match statat(dir, file, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => st,
        Err(Errno::NOENT) => return Ok(false),
        Err(e) => return Err(errno(file, e)),
    };
    // a symlink (or any non-regular entry) at the target is refused: nothing is followed, replaced or written
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(Refusal::refused(format!(
            "{file} in the webhook directory is not a regular file; nothing written"
        )));
    }
    if st.st_uid != uid || st.st_gid != gid || st.st_mode & 0o7777 != 0o600 {
        return Ok(false);
    }
    let fd = openat(dir, file, file_flags(), Mode::empty()).map_err(|e| match e {
        Errno::LOOP => Refusal::refused(format!("{file} became a symlink; nothing written")),
        e => errno(file, e),
    })?;
    let have = read_bounded(fd, content.len(), file)?;
    Ok(have.as_slice() == content)
}

/// Step 7 (module doc): `.tmp-<file>`, the storage account's, 0600, written, synced, renamed over `file`.
fn write_file(
    dir: &OwnedFd,
    file: &str,
    content: &[u8],
    (uid, gid): (u32, u32),
) -> Result<(), Refusal> {
    let tmp = format!("{TMP_PREFIX}{file}");
    // a temporary file an earlier run left (a crash between create and rename) is removed; a directory there refuses
    match unlinkat(dir, tmp.as_str(), AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => {}
        Err(e) => return Err(errno(&tmp, e)),
    }
    let fd = openat(
        dir,
        tmp.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| errno(&tmp, e))?;
    fchown(&fd, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid))).map_err(|e| errno(&tmp, e))?;
    // the creation mode passed the umask; the file is exactly 0600
    fchmod(&fd, Mode::from_raw_mode(0o600)).map_err(|e| errno(&tmp, e))?;
    let mut f = std::fs::File::from(fd);
    let written = f
        .write_all(content)
        .and_then(|()| f.sync_all())
        .map_err(|e| Refusal::transient(format!("{tmp}: {e}")));
    if let Err(r) = written {
        let _ = unlinkat(dir, tmp.as_str(), AtFlags::empty());
        return Err(r);
    }
    drop(f);
    // the rename replaces the directory entry; it never follows what the target named
    renameat(dir, tmp.as_str(), dir, file).map_err(|e| errno(file, e))?;
    fsync(dir).map_err(|e| errno(wf::WEBHOOK_DIR, e))
}

/// The verb (module doc), after the epoch.
///
/// # Errors
/// A refusal naming the broken rule; nothing is written by a refused request.
pub(crate) fn install_webhook_file(
    h: &Host,
    agent: &AgentIds,
    req: &HelperRequest,
    journal: &mut dyn JournalSource,
) -> Result<String, Refusal> {
    let HelperAction::InstallWebhookFile {
        service,
        name,
        kind,
        sha256,
    } = &req.action
    else {
        return Err(Refusal::refused("not an install_webhook_file request"));
    };
    if *service != wf::SERVICE {
        return Err(Refusal::refused(
            "service is not storage, the one service with webhook files",
        ));
    }
    let Some(file) = kind.file_name(name) else {
        return Err(Refusal::refused("name is not a webhook destination name"));
    };
    let rec = bound(req, name, *kind, sha256, journal)?;
    let account = storage_account(h)?;
    let o = Owners {
        root_uid: h.root_uid,
        root_gid: h.root_gid,
        agent_uid: agent.uid,
    };
    let state = state_dir(&h.root, &o)?;
    let content = staged(&state, agent, &rec)?;
    let dir = webhook_dir(&state, &o, agent, account)?;
    let sha = rec.sha256_hex();
    let shown = format!("{}/{file}", wf::WEBHOOK_DIR);
    if already_installed(&dir, &file, &content, account)? {
        fsync(&dir).map_err(|e| errno(wf::WEBHOOK_DIR, e))?;
        tracing::info!(svc = "agent", instance = "nv-stx-helper", origin = "core", f.name = %name,
            f.kind = kind.as_str(), f.sha256 = %sha, f.bytes = rec.bytes, f.journal_seq = req.journal_seq,
            "drain-queue: the webhook file is already installed; nothing written");
        return Ok(format!(
            "{shown} already holds sha256 {sha} ({} bytes)",
            rec.bytes
        ));
    }
    write_file(&dir, &file, &content, account)?;
    tracing::info!(svc = "agent", instance = "nv-stx-helper", origin = "core", f.name = %name,
        f.kind = kind.as_str(), f.sha256 = %sha, f.bytes = rec.bytes, f.journal_seq = req.journal_seq,
        "drain-queue: the webhook file is installed for the storage service");
    Ok(format!(
        "{shown} written 0600 for the storage account: sha256 {sha} ({} bytes)",
        rec.bytes
    ))
}

#[cfg(test)]
#[path = "webhook_install_tests.rs"]
mod tests;
