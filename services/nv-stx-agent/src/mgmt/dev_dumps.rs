//! The card's `dev.dumps.capture` and `dev.dumps.list` (S2.11 slice 2, WP-D1-11; the XO rulings of 17 November 2026:
//! authority = the development session plus ownership of the target installation; key-holding units never dump).
//!
//! Both run after the §3.12 checks of `dev.*` (`channel.dev`, the `pdk` role, group `dev`, the request's development
//! binding at the node's current `Development` epoch). Then, in this order, each refusal before the next step:
//!
//! **capture** (a mutation):
//! 1. the body decodes, else `ERR_MALFORMED_MESSAGE`;
//! 2. ownership: the binding's console delegate created the installation ([`installations::created_by`], read from
//!    the journal before the installation is read), else `ERR_CONCEALED_NOT_FOUND` (another binding's, an unknown and a
//!    removed installation answer alike, SEAM-17 INV-MGT-09);
//! 3. under the store's hold: the node is `Development` at the request's epoch (`CON_MODE_EPOCH_STALE`); the
//!    installation is a hosted instance's deciding record and runs (`ERR_FAILED_PREREQUISITE`); its provider unit is
//!    dumpable by name and marker ([`dd::dumpable_unit`], CT-DEP-45: `ERR_CONCEALED_DENIED` for a key-holding one);
//! 4. one helper `dev_dump` request bound to that record, waited for at most [`CAPTURE_WAIT`]: the helper re-checks
//!    all of it (its module doc) and writes the core; a refusal is the helper's code, no result in time is
//!    `ERR_OUTCOME_UNKNOWN` (the capture may still be written: `dev.dumps.list` shows it);
//! 5. executed only: the J1 `tel.capture.created` record is durable before the capture is answered ([`settle`]);
//!    a refused or unknown capture writes none.
//!
//! **list** (a read): the labels in [`dd::DEV_DUMPS_DIR`]`/<capture>/` (root `nvstx-agent` 0440, sealed by the
//! helper) of installations the binding's delegate created, at most `MAX_DEV_DUMPS`, ascending by capture ID; an
//! unreadable or foreign label is left out silently, and the bound's cut is counted in `omitted`.

use std::path::Path;
use std::time::Duration;

use aws_lc_rs::rand::SystemRandom;
use nv_stx_config::bootstrap::HOSTABLE_PROVIDERS;
use nv_stx_config::dev_dump::{self as dd, CaptureLabel, DumpReport, MAX_FILE_BYTES};
use nv_stx_config::devmode::NodeMode;
use nv_stx_config::helper::{self, HelperAction, HelperRequest, HostedInstance, Outcome};
use nv_stx_config::provider_run;
use nv_stx_console_proto::envelope::{
    CaptureKind, DevBinding, DevDump, DevDumpCapture, DevDumpCaptured, DevDumpChunk, DevDumpFetch,
    DevDumps, DevProfileStart, DevProfileStarted, MAX_DEV_DUMPS,
};
use nv_stx_errors::{ErrorCode, con, err, registry};
use nv_stx_types::id::{CaptureId, InstallationId, NodeId, OperationId, PrincipalId};

use super::installations;
use super::listener::OsEntropy;
use super::package::PackageHost;
use crate::devmode::ModeState;

/// How long `dev.dumps.capture` waits for the helper's result (XO, 17 November 2026: 8.5 s, then outcome unknown).
pub(crate) const CAPTURE_WAIT: Duration = Duration::from_millis(8500);

/// `dev.dumps.capture` of `body` for the binding's console delegate `owner` (module doc). Blocking: run it off the
/// channel's task.
///
/// # Errors
/// The module doc's codes.
pub(crate) fn capture(
    p: &PackageHost,
    owner: PrincipalId,
    dev: &DevBinding,
    body: &[u8],
    wait: Duration,
) -> Result<DevDumpCaptured, ErrorCode> {
    let c = DevDumpCapture::decode(body).map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
    let id = c.installation_id;
    let (instance, seq, release, node, epoch) = bind(p, owner, dev, &id)?;
    let mut rng = OsEntropy(SystemRandom::new());
    let capture_id = CaptureId::generate(&mut rng).map_err(|_| err::ERR_INTERNAL)?;
    let request_id = OperationId::generate(&mut rng).map_err(|_| err::ERR_INTERNAL)?;
    let req = HelperRequest {
        request_id,
        node_id: node,
        journal_seq: seq,
        expected_development_epoch: epoch,
        action: HelperAction::DevDump {
            installation_id: id,
            instance,
            capture_id,
            session: dev.dev_session_id,
        },
    };
    let (queue, results, _) = p.helper();
    // 4. the helper, bounded
    tracing::info!(f.capture_id = %capture_id, f.installation_id = %id.to_text(), f.instance = instance.as_str(),
        f.dev_session_id = %dev.dev_session_id.to_text(), f.journal_seq = seq, "dev.dumps.capture: dump requested");
    let pending = Pending {
        principal: owner,
        node,
        capture_id,
        request_id,
        installation_id: id,
        instance,
        dev_session: dev.dev_session_id,
        development_epoch: dev.development_epoch,
        journal_seq: seq,
        release,
    };
    settle(p, &pending, helper::submit(queue, results, &req, wait))
}

/// Steps 2 and 3 under the store's hold, then the node: the deciding record's instance, seq and release, the node ID
/// and the node's development epoch.
fn bind(
    p: &PackageHost,
    owner: PrincipalId,
    dev: &DevBinding,
    id: &InstallationId,
) -> Result<
    (
        HostedInstance,
        u64,
        [u8; 32],
        NodeId,
        nv_stx_types::generation::DevelopmentEpoch,
    ),
    ErrorCode,
> {
    p.install_txn(|t| {
        let (instance, seq, release) = decide(t.journal.frames(), t.mode, owner, dev, id)?;
        let node = t
            .journal
            .node_id()
            .and_then(|n| NodeId::from_bytes(n).ok())
            .ok_or(err::ERR_INTERNAL)?;
        Ok((instance, seq, release, node, t.mode.epoch))
    })
}

/// `dev.profiles.start` of `body` for the binding's console delegate `owner` (S2.11 slice 3; XO, 18 November 2026):
/// the capture's steps with a profile. The body decodes with seconds 1..=5 and hz 1..=999 (else
/// `ERR_MALFORMED_MESSAGE`); steps 2-3 as [`capture`] (ownership, mode and epoch, the deciding record, CT-DEP-45 by
/// name); one helper `dev_profile` request, waited for at most `wait`; then [`settle_profile`]. Blocking.
///
/// # Errors
/// As [`capture`].
pub(crate) fn profile(
    p: &PackageHost,
    owner: PrincipalId,
    dev: &DevBinding,
    body: &[u8],
    wait: Duration,
) -> Result<DevProfileStarted, ErrorCode> {
    let s = DevProfileStart::decode(body).map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
    let spec = dd::ProfileSpec::new(s.seconds, s.hz).ok_or(err::ERR_MALFORMED_MESSAGE)?;
    let id = s.installation_id;
    let (instance, seq, release, node, epoch) = bind(p, owner, dev, &id)?;
    let mut rng = OsEntropy(SystemRandom::new());
    let capture_id = CaptureId::generate(&mut rng).map_err(|_| err::ERR_INTERNAL)?;
    let request_id = OperationId::generate(&mut rng).map_err(|_| err::ERR_INTERNAL)?;
    let req = HelperRequest {
        request_id,
        node_id: node,
        journal_seq: seq,
        expected_development_epoch: epoch,
        action: HelperAction::DevProfile {
            installation_id: id,
            instance,
            capture_id,
            session: dev.dev_session_id,
            spec,
        },
    };
    let (queue, results, _) = p.helper();
    tracing::info!(f.capture_id = %capture_id, f.installation_id = %id.to_text(), f.instance = instance.as_str(),
        f.dev_session_id = %dev.dev_session_id.to_text(), f.journal_seq = seq, f.seconds = spec.seconds(),
        f.hz = spec.hz(), "dev.profiles.start: profile requested");
    let pending = Pending {
        principal: owner,
        node,
        capture_id,
        request_id,
        installation_id: id,
        instance,
        dev_session: dev.dev_session_id,
        development_epoch: dev.development_epoch,
        journal_seq: seq,
        release,
    };
    settle_profile(p, &pending, helper::submit(queue, results, &req, wait))
}

/// The profile's step 5, as [`settle`]: executed, its report read and its J1 `tel.profile.created` record (0x000C0005,
/// action 123; nv-stx3, 18 November 2026) durable before the answer (A1); refused, the helper's code, no record; no
/// result or a failed request, `ERR_OUTCOME_UNKNOWN`, no record, the warning carrying the capture ID.
pub(crate) fn settle_profile(
    p: &PackageHost,
    w: &Pending,
    submitted: std::io::Result<Option<(Outcome, Option<String>, String)>>,
) -> Result<DevProfileStarted, ErrorCode> {
    let capture_id = w.capture_id;
    match submitted {
        Ok(Some((Outcome::Executed, _, detail))) => {
            let Some(r) =
                dd::ProfileReport::from_detail(&detail).filter(|r| r.capture_id == capture_id)
            else {
                tracing::warn!(f.capture_id = %capture_id, f.request_id = %w.request_id,
                    "dev.profiles.start: the helper's report does not read; the profile may be written, unrecorded");
                return Err(err::ERR_INTERNAL);
            };
            let c = super::console_audit::ProfileCreated {
                principal: *w.principal.as_bytes(),
                capture_id: *capture_id.as_bytes(),
                installation_id: *w.installation_id.as_bytes(),
                instance: w.instance.as_str().to_owned(),
                dev_session: *w.dev_session.as_bytes(),
                development_epoch: w.development_epoch,
                journal_seq: w.journal_seq,
                release: w.release,
                profile_size: r.size,
                profile_sha256: r.sha256,
                seconds: r.spec.seconds(),
                frequency_hz: r.spec.hz(),
                samples_lost: None,
            };
            let written = p.install_txn(|t| {
                let at = super::claim_audit::unix_ns(t.now_unix_ms).ok_or(err::ERR_INTERNAL)?;
                let ev = super::console_audit::profile_created_decoded(*w.node.as_bytes(), at, &c)
                    .map_err(|_| err::ERR_INTERNAL)?;
                t.journal
                    .append_audit_event(&ev)
                    .map(|_| ())
                    .map_err(|_| err::ERR_OUTCOME_UNKNOWN)
            });
            if written.is_err() {
                tracing::warn!(f.capture_id = %capture_id, f.request_id = %w.request_id,
                    "dev.profiles.start: the profile was written but its tel.profile.created record was not; not acknowledged");
                return Err(err::ERR_OUTCOME_UNKNOWN);
            }
            Ok(DevProfileStarted {
                capture_id,
                size: r.size,
                sha256: r.sha256,
                seconds: r.spec.seconds(),
                hz: r.spec.hz(),
                critical_keys: Vec::new(),
            })
        }
        Ok(Some((Outcome::Refused, code, _))) => {
            let code = code
                .as_deref()
                .and_then(registry::lookup_name)
                .map_or(err::ERR_FAILED_PREREQUISITE, |e| e.code());
            tracing::warn!(f.capture_id = %capture_id, f.code = %code, "dev.profiles.start: the helper refused");
            Err(code)
        }
        Ok(None) => {
            tracing::warn!(f.capture_id = %capture_id, f.request_id = %w.request_id,
                "dev.profiles.start: no helper result in time; the outcome is unknown");
            Err(err::ERR_OUTCOME_UNKNOWN)
        }
        Err(e) => {
            tracing::warn!(f.capture_id = %capture_id, f.request_id = %w.request_id, f.error_kind = ?e.kind(),
                "dev.profiles.start: the helper request failed; the outcome is unknown");
            Err(err::ERR_OUTCOME_UNKNOWN)
        }
    }
}

/// What a capture's answer and its `tel.capture.created` record need besides the helper's report.
pub(crate) struct Pending {
    pub(crate) principal: PrincipalId,
    pub(crate) node: NodeId,
    pub(crate) capture_id: CaptureId,
    pub(crate) request_id: OperationId,
    pub(crate) installation_id: InstallationId,
    pub(crate) instance: HostedInstance,
    pub(crate) dev_session: nv_stx_types::id::DevSessionId,
    pub(crate) development_epoch: std::num::NonZeroU64,
    pub(crate) journal_seq: u64,
    pub(crate) release: [u8; 32],
}

/// Step 5: the helper's `submitted` outcome. Executed: the report is read, then the card's J1 `tel.capture.created`
/// record (0x000C0004, action 121) is written through the journal's audit-only door, durable before the capture is
/// answered (SEAM-18 INV-TEL-02, A1); a record not written is `ERR_OUTCOME_UNKNOWN` (the capture exists, unanswered).
/// Refused: the helper's code, no record. No result or a failed request: `ERR_OUTCOME_UNKNOWN`, no record, and the
/// warning carries the capture ID so a later reconcile finds the capture.
pub(crate) fn settle(
    p: &PackageHost,
    w: &Pending,
    submitted: std::io::Result<Option<(Outcome, Option<String>, String)>>,
) -> Result<DevDumpCaptured, ErrorCode> {
    let capture_id = w.capture_id;
    match submitted {
        Ok(Some((Outcome::Executed, _, detail))) => {
            let r = DumpReport::from_detail(&detail).ok_or(err::ERR_INTERNAL)?;
            if r.capture_id != capture_id {
                return Err(err::ERR_INTERNAL);
            }
            let c = super::console_audit::CaptureCreated {
                principal: *w.principal.as_bytes(),
                capture_id: *capture_id.as_bytes(),
                installation_id: *w.installation_id.as_bytes(),
                instance: w.instance.as_str().to_owned(),
                dev_session: *w.dev_session.as_bytes(),
                development_epoch: w.development_epoch,
                journal_seq: w.journal_seq,
                release: w.release,
                core_size: r.size,
                core_sha256: r.sha256,
                truncated_bytes: r.truncated_bytes,
                unreadable_segments: r.unreadable_segments,
            };
            let written = p.install_txn(|t| {
                let at = super::claim_audit::unix_ns(t.now_unix_ms).ok_or(err::ERR_INTERNAL)?;
                let ev = super::console_audit::capture_created_decoded(*w.node.as_bytes(), at, &c)
                    .map_err(|_| err::ERR_INTERNAL)?;
                t.journal
                    .append_audit_event(&ev)
                    .map(|_| ())
                    .map_err(|_| err::ERR_OUTCOME_UNKNOWN)
            });
            if written.is_err() {
                tracing::warn!(f.capture_id = %capture_id, f.request_id = %w.request_id,
                    "dev.dumps.capture: the capture was written but its tel.capture.created record was not; not acknowledged");
                return Err(err::ERR_OUTCOME_UNKNOWN);
            }
            Ok(DevDumpCaptured {
                capture_id,
                size: r.size,
                sha256: r.sha256,
                truncated_bytes: r.truncated_bytes,
                critical_keys: Vec::new(),
            })
        }
        Ok(Some((Outcome::Refused, code, _))) => {
            let code = code
                .as_deref()
                .and_then(registry::lookup_name)
                .map_or(err::ERR_FAILED_PREREQUISITE, |e| e.code());
            tracing::warn!(f.capture_id = %capture_id, f.code = %code, "dev.dumps.capture: the helper refused");
            Err(code)
        }
        Ok(None) => {
            tracing::warn!(f.capture_id = %capture_id, f.request_id = %w.request_id,
                "dev.dumps.capture: no helper result in time; the outcome is unknown");
            Err(err::ERR_OUTCOME_UNKNOWN)
        }
        Err(e) => {
            tracing::warn!(f.capture_id = %capture_id, f.request_id = %w.request_id, f.error_kind = ?e.kind(),
                "dev.dumps.capture: the helper request failed; the outcome is unknown");
            Err(err::ERR_OUTCOME_UNKNOWN)
        }
    }
}

/// Steps 2 and 3 of the capture over the journal's `frames` and the node's `mode` (module doc): the instance and
/// the deciding record's seq the helper request is bound to, and its release artifact digest.
pub(crate) fn decide(
    frames: &[nv_stx_journal::frame::Frame],
    mode: ModeState,
    owner: PrincipalId,
    dev: &DevBinding,
    id: &InstallationId,
) -> Result<(HostedInstance, u64, [u8; 32]), ErrorCode> {
    // 2. ownership first, from the journal, before the installation is read
    if !installations::created_by(frames, owner, id) {
        return Err(err::ERR_CONCEALED_NOT_FOUND);
    }
    // 3. development at the request's epoch, the running deciding record, a dumpable provider
    if mode.mode != NodeMode::Development || mode.epoch.get() != dev.development_epoch.get() {
        return Err(con::CON_MODE_EPOCH_STALE);
    }
    let fold = provider_run::fold(frames.iter().map(|f| {
        (
            f.seq,
            f.record_type,
            f.payload_version,
            f.payload.as_slice(),
        )
    }))
    .map_err(|_| err::ERR_DEPENDENCY_UNAVAILABLE)?;
    let (instance, seq, release) = HOSTABLE_PROVIDERS
        .iter()
        .find_map(|i| {
            fold.deciding(i)
                .filter(|(_, r)| r.installation_id == *id && provider_run::runs(r))
                .and_then(|(s, r)| i.parse::<HostedInstance>().ok().map(|h| (h, s, r.artifact)))
        })
        .ok_or(err::ERR_FAILED_PREREQUISITE)?;
    // CT-DEP-45: a key-holding (or unmarked) provider never dumps
    dd::dumpable_unit(&dd::provider_service(instance)).map_err(|_| err::ERR_CONCEALED_DENIED)?;
    Ok((instance, seq, release))
}

/// `dev.dumps.list` for the binding's console delegate `owner`, from the labels below `dir` (module doc).
///
/// # Errors
/// `ERR_DEPENDENCY_UNAVAILABLE` if the journal cannot be read.
pub(crate) fn list(p: &PackageHost, owner: PrincipalId, dir: &Path) -> Result<DevDumps, ErrorCode> {
    let owned: Vec<InstallationId> =
        p.install_txn(|t| Ok(installations::created_ids(t.journal.frames(), owner).collect()))?;
    let mut found: Vec<DevDump> = Vec::new();
    let owner_uid = match std::fs::metadata(dir) {
        Ok(m) => std::os::unix::fs::MetadataExt::uid(&m),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(DevDumps {
                dumps: Vec::new(),
                omitted: 0,
                critical_keys: Vec::new(),
            });
        }
        Err(_) => return Err(err::ERR_DEPENDENCY_UNAVAILABLE),
    };
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(DevDumps {
                dumps: Vec::new(),
                omitted: 0,
                critical_keys: Vec::new(),
            });
        }
        Err(_) => return Err(err::ERR_DEPENDENCY_UNAVAILABLE),
    };
    for e in entries.flatten() {
        let Some(capture) = e
            .file_name()
            .to_str()
            .and_then(|n| CaptureId::parse_text(n).ok())
        else {
            continue;
        };
        let Some(label) = read_label(&e.path().join(dd::label_name(capture)), owner_uid) else {
            continue;
        };
        if label.capture_id() != capture || !owned.contains(&label.installation_id()) {
            continue;
        }
        // the data file's size from the sealed directory's listing (root `nvstx-agent` 0750)
        let size =
            std::fs::symlink_metadata(e.path().join(label.file(capture).0)).map_or(0, |m| m.len());
        found.push(label.entry(size));
    }
    found.sort_by(|a, b| a.capture_id.as_bytes().cmp(b.capture_id.as_bytes()));
    let omitted = u64::try_from(found.len().saturating_sub(MAX_DEV_DUMPS)).unwrap_or(u64::MAX);
    found.truncate(MAX_DEV_DUMPS);
    Ok(DevDumps {
        dumps: found,
        omitted,
        critical_keys: Vec::new(),
    })
}

/// `dev.dumps.fetch` of `body` for the binding's console delegate `owner`, from the captures below `dir` (S2.11 slice
/// 2b; a read). In order, each refusal before the next step:
/// 1. the body decodes (`length` 1..=61440), else `ERR_MALFORMED_MESSAGE`;
/// 2. the capture's label is sealed ([`open_sealed`]), names this capture and an installation the delegate created
///    ([`installations::created_ids`]), and its data file (a dump's core, a profile's `perf.data`; S2.11 slice 3) is
///    sealed and at most [`dd::MAX_CORE_FILE_BYTES`] (a profile's [`dd::MAX_PROFILE_FILE_BYTES`]) long, else
///    `ERR_CONCEALED_NOT_FOUND` (another binding's, an unknown and an unreadable capture answer alike);
/// 3. at every offset: the journal holds the capture's `tel.capture.created` record (a profile's `tel.profile.created`;
///    a record of the other kind does not count), else `ERR_FAILED_PREREQUISITE`
///    (a capture whose outcome was unknown was never recorded, and no byte of it is fetched: the core may hold keys
///    and tenant data, and every byte served has its audit record; XO, 18 November 2026); the answer at offset 0
///    carries the record's core SHA-256 for the client's whole-file check;
/// 4. the core's bytes from `offset`, at most `length` (none at or past the end), and its size when read.
///
/// Blocking: run it off the channel's task.
///
/// # Errors
/// As above; `ERR_DEPENDENCY_UNAVAILABLE` when the journal or the core cannot be read.
pub(crate) fn fetch(
    p: &PackageHost,
    owner: PrincipalId,
    body: &[u8],
    dir: &Path,
) -> Result<DevDumpChunk, ErrorCode> {
    use std::os::unix::fs::{FileExt, MetadataExt};
    let f = DevDumpFetch::decode(body).map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
    let cp = f.capture_id;
    let (owned, recorded) = p.install_txn(|t| {
        let frames = t.journal.frames();
        let owned: Vec<InstallationId> = installations::created_ids(frames, owner).collect();
        Ok((owned, recorded_sha256(frames, cp)))
    })?;
    let hidden = err::ERR_CONCEALED_NOT_FOUND;
    let owner_uid = std::fs::metadata(dir).map_err(|_| hidden)?.uid();
    let capture_dir = dir.join(cp.to_string());
    let label = read_label(&capture_dir.join(dd::label_name(cp)), owner_uid).ok_or(hidden)?;
    if label.capture_id() != cp || !owned.contains(&label.installation_id()) {
        return Err(hidden);
    }
    let (name, max) = label.file(cp);
    let core = open_sealed(&capture_dir.join(name), owner_uid).ok_or(hidden)?;
    let total = core
        .metadata()
        .map_err(|_| err::ERR_DEPENDENCY_UNAVAILABLE)?
        .len();
    if total > max {
        tracing::warn!(f.capture_id = %cp, f.size = total, "dev.dumps.fetch: the file is longer than its writer can write");
        return Err(hidden);
    }
    // the record must be of the label's kind: tel.capture.created for a core, tel.profile.created for a profile
    let Some(recorded) = recorded.filter(|(k, _)| *k == label.kind()).map(|(_, h)| h) else {
        tracing::warn!(f.capture_id = %cp, f.offset = f.offset, "dev.dumps.fetch: no creation record of the capture's kind");
        return Err(err::ERR_FAILED_PREREQUISITE);
    };
    let sha256 = (f.offset == 0).then_some(recorded);
    let n = f.length.min(total.saturating_sub(f.offset));
    let mut data = vec![0u8; usize::try_from(n).map_err(|_| err::ERR_INTERNAL)?];
    let mut got = 0usize;
    while got < data.len() {
        let at = f
            .offset
            .saturating_add(u64::try_from(got).unwrap_or(u64::MAX));
        match core.read_at(data.get_mut(got..).unwrap_or_default(), at) {
            Ok(0) => break,
            Ok(k) => got = got.saturating_add(k),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(err::ERR_DEPENDENCY_UNAVAILABLE),
        }
    }
    data.truncate(got);
    Ok(DevDumpChunk {
        offset: f.offset,
        data,
        total,
        sha256,
        critical_keys: Vec::new(),
    })
}

/// The kind and data-file SHA-256 of capture `cp`'s creation record in `frames` (`tel.capture.created` or
/// `tel.profile.created`; the newest, if repeated), if any.
fn recorded_sha256(
    frames: &[nv_stx_journal::frame::Frame],
    cp: CaptureId,
) -> Option<(CaptureKind, [u8; 32])> {
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    frames
        .iter()
        .rev()
        .filter(|f| f.record_type == crate::journal::store::AUDIT_RECORD)
        // only a frame holding the capture ID's 16 bytes is decoded (one lookup per request stays cheap)
        .filter(|f| f.payload.windows(16).any(|w| w == cp.as_bytes()))
        .find_map(|f| {
            let ev = nv_stx_telemetry::audit::decode(&f.payload).ok()?;
            match ev.event().details.as_ref()?.details.as_ref()? {
                Details::TelCaptureCreated(c) if c.capture_id.as_slice() == cp.as_bytes() => {
                    hex32(&c.core_sha256).map(|h| (CaptureKind::Core, h))
                }
                Details::TelProfileCreated(c) if c.capture_id.as_slice() == cp.as_bytes() => {
                    hex32(&c.profile_sha256).map(|h| (CaptureKind::Profile, h))
                }
                _ => None,
            }
        })
}

/// 64 lowercase hex digits as 32 bytes.
fn hex32(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 32];
    for (o, &[hi, lo]) in out.iter_mut().zip(b.as_chunks::<2>().0) {
        *o = nib(hi)? << 4 | nib(lo)?;
    }
    Some(out)
}

/// A sealed file of the capture (its label or core) opened for reading, `None` unless it is a regular file of the
/// dumps directory's owner (`owner_uid`; root on a card) with one link. Opened `O_NOFOLLOW | O_NONBLOCK`, so a link
/// or a FIFO the provider planted before the seal is never followed nor waited on (review M3).
pub(crate) fn open_sealed(path: &Path, owner_uid: u32) -> Option<std::fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let f = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(
            (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK)
                .bits()
                .cast_signed(),
        )
        .open(path)
        .ok()?;
    let m = f.metadata().ok()?;
    (m.file_type().is_file() && m.uid() == owner_uid && m.nlink() == 1).then_some(f)
}

/// A sealed capture's label: a dump's (written by the dump writer) or a profile's (written by the helper).
enum Sealed {
    Core(CaptureLabel),
    Profile(dd::ProfileLabel),
}

impl Sealed {
    fn capture_id(&self) -> CaptureId {
        match self {
            Self::Core(l) => l.capture_id,
            Self::Profile(l) => l.capture_id,
        }
    }
    fn installation_id(&self) -> InstallationId {
        match self {
            Self::Core(l) => l.installation_id,
            Self::Profile(l) => l.installation_id,
        }
    }
    fn kind(&self) -> CaptureKind {
        match self {
            Self::Core(_) => CaptureKind::Core,
            Self::Profile(_) => CaptureKind::Profile,
        }
    }
    /// The capture's data file and the most bytes its writer can leave.
    fn file(&self, cp: CaptureId) -> (String, u64) {
        match self {
            Self::Core(_) => (dd::core_name(cp), dd::MAX_CORE_FILE_BYTES),
            Self::Profile(_) => (dd::profile_name(cp), dd::MAX_PROFILE_FILE_BYTES),
        }
    }
    /// The list entry of the capture, its data file `size` bytes long.
    fn entry(&self, size: u64) -> DevDump {
        let (instance, epoch, truncated_bytes, unreadable_segments) = match self {
            Self::Core(l) => (
                l.instance,
                l.development_epoch,
                l.truncated_bytes,
                l.unreadable_segments,
            ),
            Self::Profile(l) => (l.instance, l.development_epoch, 0, 0),
        };
        DevDump {
            capture_id: self.capture_id(),
            installation_id: self.installation_id(),
            instance: instance.as_str().to_owned(),
            size,
            truncated_bytes,
            unreadable_segments,
            development_epoch: std::num::NonZeroU64::new(epoch.get())
                .unwrap_or(std::num::NonZeroU64::MIN),
            kind: self.kind(),
        }
    }
}

/// One label, bounded and parsed as a dump's or a profile's; `None` when it does not read or is not sealed
/// ([`open_sealed`]).
fn read_label(path: &Path, owner_uid: u32) -> Option<Sealed> {
    use std::io::Read;
    let f = open_sealed(path, owner_uid)?;
    let mut b = Vec::new();
    f.take(MAX_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut b)
        .ok()?;
    CaptureLabel::parse(&b)
        .map(Sealed::Core)
        .or_else(|_| dd::ProfileLabel::parse(&b).map(Sealed::Profile))
        .ok()
}
