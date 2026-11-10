//! `nv-stx-helper drain-queue --queue /run/nv-stx/helper/queue`: the helper's `UnitControl` verb (SEAM-19 §3.6,
//! S1.18 slice 2a; S2.2 task 5d-b-1, the plan "installation-driven provider control" decisions 1-2 and amendments A1-A3
//! of the SEAM-19 co-owners).
//!
//! One run:
//! 1. takes one request and consumes the queue first (`queue.rs`);
//! 2. parses it ([`HelperRequest`]): the file must be `<request_id>.json`;
//! 3. a `request_id` in the done ring gets its recorded result written again, and nothing runs;
//! 4. authorizes it ([`authorize`]); anything else is refused with `DEP_HELPER_REFUSED`, the cause named in the
//!    result, and no systemctl call. The unit must be `nv-stx-provider@<i>.socket` with `<i>` in the closed charset and
//!    the closed hostable list, Start or Stop, with no instance token. The helper then reads the host journal itself
//!    ([`read_host_journal`], never the agent's word): the frame at the request's `journal_seq` must be a `0x8032`
//!    installation record of instance `<i>`, and the latest `0x8032` record of `<i>` (A2). `Stop` needs that record
//!    not to be active and enabled; when the journal cannot be read whole, `Stop` still passes on the unit rule alone
//!    (a provider can always be stopped; logged at warn), while `Start` fails closed. `Start` needs the record active
//!    and enabled, its artifact equal to `expected_release` and
//!    to the admitted release, the persisted epoch, and the instance's service account (ruling (a): in the compiled
//!    table, present in `/etc/passwd` and `/etc/group`, uid and gid not 0). node.toml is not read: the journal is the
//!    start authority;
//! 5. acts: `Start` writes the socket and service drop-ins (the service's carries `ExecStart=`, derived by the helper
//!    from the admitted release, `exec_start.rs`, A3, plus `User=` and `Group=`), then `systemctl daemon-reload` and
//!    `systemctl start nv-stx-provider@<i>.socket`; `Stop` runs `systemctl stop nv-stx-provider@<i>.socket` then
//!    `systemctl stop nv-stx-provider@<i>.service`, and writes no drop-in (the existing ones stay; the next `Start`
//!    rewrites them);
//! 6. writes `results/<request_id>.json` and records the request in the done ring (refusals too, so a re-delivered
//!    request returns the same refusal).
//!
//! Steps 4-5 dispatch on the verb: `unit_control` as above; `install_release` and `activate_generation` (S1.7) check
//! the persisted epoch ([`JournalSource`]; `DEP_MODE_EPOCH_STALE` when it differs) and then run the writer in
//! `install.rs`; `ActivateGeneration` also applies the release's own account fragment, validated closed, with
//! `systemd-sysusers` through the same port before it moves the link (`provider_account.rs`, S2.2 task 5d-b). Steps
//! 1-3 and 6 are shared.
//!
//! The host journal is read once per run by [`JournalReader`], read-only and as root, through `nv-stx-journal`'s
//! recovery scan; that one read feeds both the epoch gate and the `0x8032` binding, and either fails closed when the
//! journal cannot be read whole (a provider `Stop` excepted, as above).
//!
//! systemctl is `/usr/bin/systemctl` with a fixed argv, a cleared environment, stdin `/dev/null` and no shell, behind
//! the [`Systemctl`] port. Nothing in a drop-in comes from the request.

use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::time::Duration;

use nv_stx_config::bootstrap::{
    INTERIM_CP023_SOCKET_GROUP, interim_provider_entrypoint, interim_provider_service_account,
};
use nv_stx_config::core_layout::{AGENT_HOME, SYSTEMD_SYSUSERS};
use nv_stx_config::devmode::NEVER_ENTERED;
use nv_stx_config::devmode_record;
use nv_stx_config::helper::{
    ActivationTarget, HelperAction, HelperRequest, HelperResult, HostedInstance, Outcome, UnitOp,
};
use nv_stx_config::installation_record::InstallationState;
use nv_stx_config::provider_run::{self, Fold};
use nv_stx_journal::frame::{FLAG_SNAPSHOT, FLAG_TOMBSTONE, Frame, JOURNAL_HEADER};
use nv_stx_journal::header::header_payload;
use nv_stx_journal::recover::{self, ReadOnly, State};
use nv_stx_journal::tombstone::RECORD_TYPE as TOMBSTONE;
use nv_stx_types::artifact::ArtifactDigest;
use nv_stx_types::generation::DevelopmentEpoch;
use rustix::fs::{Dir, Mode, OFlags};
use rustix::io::Errno;

use crate::accounts::{self, AgentIds};
use crate::exec_start;
use crate::fsview::{self, Kind};
use crate::install::{self, InstallPorts, NoFailpoints, Owners};
use crate::prepare::{ChildStatus, MAX_ACCOUNT_FILE_BYTES, run_bounded};
use crate::provider_account;
use crate::queue::{self, HELPER_REL, Refusal, Taken, errno};
use crate::release::{self, CARD_STATE, ReleaseRoot};

/// systemctl, by absolute path.
pub(crate) const SYSTEMCTL: &str = "/usr/bin/systemctl";

/// The runtime unit directory the drop-ins go beside (SEAM-19 §3.9: `/usr/local/lib/systemd/system/<unit>.d/`).
const UNIT_DIR_REL: &str = "usr/local/lib/systemd/system";

/// The drop-in file name (§3.9).
pub(crate) const DROPIN: &str = "50-nv-stx.conf";

const SYSTEMCTL_TIMEOUT: Duration = Duration::from_secs(60);

/// The code of a request bound to an epoch that is no longer the persisted one (InstallRelease, ActivateGeneration).
pub(crate) const MODE_EPOCH_STALE: &str = "DEP_MODE_EPOCH_STALE";

/// `nv-stx-provider@<instance>.service`, the service its socket activates.
pub(crate) fn provider_service(instance: HostedInstance) -> String {
    format!("nv-stx-provider@{}.service", instance.as_str())
}

/// The fixed systemctl calls, and `ActivateGeneration`'s one `systemd-sysusers` call; nothing else is ever run. The
/// instance is an entry of the closed hostable list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Call {
    DaemonReload,
    StartSocket(HostedInstance),
    StopSocket(HostedInstance),
    StopService(HostedInstance),
    /// `systemd-sysusers /var/lib/nv-stx/releases/<hex>/sysusers.d/<account>.conf`: the release-tree fragment
    /// `provider_account::apply` validated, `account` from the compiled table (S2.2 task 5d-b).
    Sysusers {
        release: ArtifactDigest,
        account: &'static str,
    },
}

impl Call {
    /// The argv, program first.
    pub(crate) fn argv(self) -> Vec<String> {
        let v = |verb: &str, unit: String| vec![SYSTEMCTL.to_owned(), verb.to_owned(), unit];
        match self {
            Self::DaemonReload => vec![SYSTEMCTL.to_owned(), "daemon-reload".to_owned()],
            Self::StartSocket(i) => v("start", provider_run::provider_socket(i)),
            Self::StopSocket(i) => v("stop", provider_run::provider_socket(i)),
            Self::StopService(i) => v("stop", provider_service(i)),
            // SEAM-19 INV-DEP-34: one path, the validated release-tree file; never --remove, --root or a request path
            Self::Sysusers { release, account } => vec![
                SYSTEMD_SYSUSERS.to_owned(),
                provider_account::fragment_path(&release, account),
            ],
        }
    }
}

/// Runs systemctl (and `ActivateGeneration`'s `systemd-sysusers`). Production runs the fixed argv; tests record the
/// calls.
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
}

/// The real systemctl.
pub(crate) struct SystemSystemctl;

impl Systemctl for SystemSystemctl {
    fn run(&mut self, call: Call) -> Result<ChildStatus, Refusal> {
        let argv = call.argv();
        let argv: Vec<&str> = argv.iter().map(String::as_str).collect();
        // INV-DEP-34 helper: a fixed argv by absolute path, env_clear, stdin /dev/null, no shell
        run_bounded(&argv, SYSTEMCTL_TIMEOUT)
            .map(|o| o.status)
            .map_err(|e| Refusal::transient(format!("systemctl: {e:?}")))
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
        let mut epoch = NEVER_ENTERED.1;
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
            epoch = r.development_epoch;
        }
        Ok(epoch)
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
    let rel = format!("{}/{JOURNAL_SUBDIR}", AGENT_HOME.trim_start_matches('/'));
    let dir_shown = h.root_path.join(&rel).display().to_string();
    let shown = |name: &str| format!("{dir_shown}/{name}");
    let dir = match fsview::open_dir(&h.root, &rel) {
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

/// `/etc/passwd` and `/etc/group`, parsed (root-owned, not group- or other-writable).
pub(crate) fn account_files(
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
        /// The record's instance, an entry of the closed hostable list.
        instance: HostedInstance,
        release: ArtifactDigest,
        host_uid: u32,
        /// The service drop-in's `User=`, from the compiled table.
        user: &'static str,
        /// The service drop-in's `Group=`, from the compiled table.
        group: &'static str,
        /// The service drop-in's `ExecStart=`, derived from the admitted release (A3).
        exec_start: String,
    },
    Stop {
        instance: HostedInstance,
    },
}

/// The admitted release of `instance` (R-D; `release.rs`), keyed by its entrypoint in the compiled table.
pub(crate) fn admitted_release(
    h: &Host,
    instance: HostedInstance,
) -> Result<ArtifactDigest, Refusal> {
    let i = instance.as_str();
    let Some(entrypoint) = interim_provider_entrypoint(i) else {
        return Err(Refusal::refused(format!(
            "{i} has no entrypoint in the compiled table"
        )));
    };
    release::admitted_release(
        &ReleaseRoot {
            root: &h.root,
            root_path: &h.root_path,
            state: &CARD_STATE,
            owner_uid: h.root_uid,
        },
        (i, entrypoint),
    )
    .map_err(|e| Refusal::refused(format!("{i} has no admitted release: {e}")))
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
    // SEAM-19 INV-DEP-34: only nv-stx-provider@<hostable instance>.socket, closed charset; no other unit
    let Some(instance) = provider_run::provider_socket_instance(unit.as_str()) else {
        return Err(Refusal::refused(format!(
            "unit {} is not nv-stx-provider@<instance>.socket of a hostable provider instance",
            unit.as_str()
        )));
    };
    let i = instance.as_str();
    // the helper reads the journal itself: the agent's word is never the authority (decision 2)
    let fold = match journal.installations() {
        Ok(fold) => fold,
        // SEAM-19 INV-DEP-34: a provider can always be stopped (A2); an unreadable journal is when an operator may
        // need it most, so Stop skips the binding and the epoch there, never the unit rule above; Start fails closed
        Err(r) if matches!(op, UnitOp::Stop) => {
            tracing::warn!(svc = "agent", instance = "nv-stx-helper", origin = "core", f.unit = unit.as_str(),
                f.journal_seq = req.journal_seq, f.transient = r.transient, f.detail = %r.detail,
                "drain-queue: the host journal cannot be read whole; Stop proceeds without the record binding");
            return Ok(Plan::Stop { instance });
        }
        Err(r) => return Err(r),
    };
    let seq = req.journal_seq;
    let Some(rec) = fold.at(seq) else {
        return Err(Refusal::refused(format!(
            "journal_seq {seq} names no 0x8032 installation record (missing, or a record of another type)"
        )));
    };
    if rec.instance != instance {
        return Err(Refusal::refused(format!(
            "unit instance {i} is not the instance {} of the 0x8032 record at journal_seq {seq}",
            rec.instance.as_str()
        )));
    }
    // A2: a stale journal_seq is refused; the record must still be the instance's latest
    match fold.latest(i) {
        Some((latest, _)) if latest == seq => {}
        Some((latest, _)) => {
            return Err(Refusal::refused(format!(
                "the 0x8032 record at journal_seq {seq} is superseded by the record at seq {latest} for {i}"
            )));
        }
        None => {
            return Err(Refusal::refused(format!(
                "journal_seq {seq} names no 0x8032 installation record"
            )));
        }
    }
    if matches!(op, UnitOp::Stop) {
        // A2: a provider can always be stopped unless its latest record says it runs
        if provider_run::runs(rec) {
            return Err(Refusal::refused(format!(
                "Stop of {i} is refused: its latest 0x8032 record (seq {seq}) is active and enabled"
            )));
        }
        return Ok(Plan::Stop { instance });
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
    let release = admitted_release(h, instance)?;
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
    let (user, group) = service_account(&h.root, h.root_uid, i)?;
    let owners = Owners {
        root_uid: h.root_uid,
        root_gid: h.root_gid,
        agent_uid: agent.uid,
    };
    // A3: ExecStart= comes from the admitted release itself, never from the request
    let exec_start = exec_start::provider_exec_start(&h.root, &owners, &release)?;
    Ok(Plan::Start {
        instance,
        release,
        host_uid: agent.uid,
        user,
        group,
        exec_start,
    })
}

/// The service drop-in's exact text: `ExecStart=` from the admitted release (A3), the service account from the
/// compiled table, the admitted release (64 lowercase hex, the form the provider parses) and the host account's uid,
/// nothing from the request.
pub(crate) fn service_dropin(
    exec_start: &str,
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
        "[Service]\nExecStart={exec_start}\nUser={user}\nGroup={group}\nEnvironment=NVSTX_PROVIDER_RELEASE_DIGEST={hex}\nEnvironment=NVSTX_PROVIDER_HOST_UID={host_uid}\n"
    )
}

/// The socket drop-in's exact text (§3.9): the provider's account from the compiled table, its host's group.
pub(crate) fn socket_dropin(user: &str) -> String {
    format!("[Socket]\nSocketUser={user}\nSocketGroup={INTERIM_CP023_SOCKET_GROUP}\n")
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

/// Writes `<unit>.d/50-nv-stx.conf` beside the units: every component of the unit directory ([`unit_dir`]) and the
/// `.d/` directory must be root-owned and not group- or other-writable; the file is root 0644, written through a
/// temporary name and renamed.
fn write_dropin(h: &Host, unit: &str, text: &str) -> Result<(), Refusal> {
    let trusted = |fd: &OwnedFd, what: &str| trusted_dir(h, fd, what);
    let units = unit_dir(h)?;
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
            instance,
            release,
            host_uid,
            user,
            group,
            exec_start,
        } => {
            let socket = provider_run::provider_socket(*instance);
            // SEAM-19 INV-DEP-34: start runs only after both drop-ins are durably in place and systemd reloaded them
            write_dropin(h, &socket, &socket_dropin(user))?;
            write_dropin(
                h,
                &provider_service(*instance),
                &service_dropin(exec_start, release, *host_uid, user, group),
            )?;
            ran(sys.run(Call::DaemonReload), Call::DaemonReload)?;
            let start = Call::StartSocket(*instance);
            ran(sys.run(start), start)?;
            Ok(format!("{socket} started for release {release}"))
        }
        Plan::Stop { instance } => {
            // the socket first, so it cannot activate the service again, then the service if it runs
            let (socket, service) = (Call::StopSocket(*instance), Call::StopService(*instance));
            ran(sys.run(socket), socket)?;
            ran(sys.run(service), service)?;
            Ok(format!(
                "{} and {} stopped",
                provider_run::provider_socket(*instance),
                provider_service(*instance)
            ))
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
        HelperAction::InstallRelease { artifact } => epoch_current(req, journal)
            .and_then(|()| install::install_release(&h.root, &owners, artifact, ports)),
        HelperAction::ActivateGeneration {
            target: ActivationTarget::Installation(instance),
            artifact,
            generation,
        } => epoch_current(req, journal).and_then(|()| {
            install::activate_generation(
                &h.root,
                &owners,
                *instance,
                artifact,
                *generation,
                ports,
                sys,
            )
        }),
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
    let result = Host::system()
        .and_then(|h| drain_queue(&h, &mut SystemSystemctl, &mut JournalReader::new(&h)));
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
