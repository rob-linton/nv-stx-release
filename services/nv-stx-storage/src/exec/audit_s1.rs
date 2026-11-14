//! SEAM-18 S1 slice: storage's node spool and the hand-over of a refused exec request to the kernel's S1 writer after
//! its answer was written (SEAM-18 §3.7 "S1, the node protected spool", "Integrity alarms", "Rejection folding";
//! SEAM-19 0.46 §3.9 spool rule, §3.20 "The node spool"; nv-stx3's rulings 1-6 and D1-D4 of 10 November 2026).
//!
//! - **Where.** `<pool mount>/nv-stx-spool/storage/`, each component created 0700 if missing and opened with
//!   `openat2(RESOLVE_BENEATH | RESOLVE_NO_XDEV | RESOLVE_NO_SYMLINKS)` from the mount's descriptor; the directory and
//!   every segment must be this process's (SEAM-13 INV-ID-58's owner rule) and the directory 0700. The producer
//!   counter is `/var/lib/nv-stx/producers/nvstx-storage/boot-seq` (SEAM-19 §3.9; the directory is the package's,
//!   never created here). Anything else leaves the spool unavailable: refusals are counted, never written elsewhere.
//! - **Bed files (ruling D1).** A `bed-config-source` build shares the directory with the bed's six fixed files (stage
//!   meters, log, spans and their `.1` rotations) and skips exactly those names; a product build skips none.
//! - **After the answer.** [`audit_answer`] runs after the terminal response was sent (`acceptor::answer_exec`): it
//!   reads the answer it was given and enqueues at most one record, never blocking (§3.7).
//!
//! The exec server is bed-only today, so a product build compiles this module for its tests alone.
#![cfg_attr(not(feature = "bed-config-source"), allow(dead_code))]

use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::Arc;

use nv_stx_errors::ErrorCode;
use nv_stx_kernel::resources::audit::spool::{OpenError, Spool, SpoolConfig};
use nv_stx_kernel::resources::audit::writer::{Rejection, S1Audit};
use nv_stx_rpc::proto;
use nv_stx_rpc::status::RpcStatus;
use nv_stx_telemetry::audit::proto::RpcRejectReason;
use nv_stx_telemetry::audit::s1::SPOOL_BUDGET_BYTES;
use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, Stat, fstat, mkdirat, openat, openat2};

/// The producer directory of storage's account (SEAM-19 §3.9 `producers/<account>/`).
pub(crate) const PRODUCERS_DIR: &str = "/var/lib/nv-stx/producers/nvstx-storage";
/// The spool's two components under a pool mount (SEAM-19 0.46 §3.9).
const SPOOL_TOP: &str = "nv-stx-spool";
const SPOOL_LEAF: &str = "storage";
/// The local nvrpc/1 listener the exec requests arrive on: one per process, so one fold table.
const EXEC_LISTENER: u16 = 1;
/// The verified role of the exec peer: only an nv-stx-lb opens an exec session (SEAM-08 §3.8).
const EXEC_PEER_ROLE: &str = "nv-stx-lb";

/// Ruling D1: the bed's six fixed files in the spool directory, skipped unread by a bed build only.
#[cfg(feature = "bed-config-source")]
pub(crate) const BED_FILES: [&str; 6] = [
    "stage-meter.v1.jsonl",
    "stage-meter.v1.jsonl.1",
    "log.v1.jsonl",
    "log.v1.jsonl.1",
    "span.v1.jsonl",
    "span.v1.jsonl.1",
];

/// The names a spool open skips: the six bed files in a bed build, none in a product build (ruling D1).
pub(crate) fn skip_names() -> &'static [&'static str] {
    #[cfg(feature = "bed-config-source")]
    {
        &BED_FILES
    }
    #[cfg(not(feature = "bed-config-source"))]
    {
        &[]
    }
}

/// `occurred_unix_ns` of an S1 record: the host's wall clock, which every S1 record labels `ClockState::Unqualified`
/// in its `ClockQualityStamp`; SEAM-06 TrustedTime is not wired to the spool, and no decision reads this value.
#[allow(
    clippy::disallowed_methods,
    reason = "an Unqualified audit timestamp, informational like the bed span lines (spans.rs); never a SEAM-06 decision"
)]
pub(crate) fn wall_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(1, |d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
}

fn owned(st: &Stat) -> bool {
    nv_stx_identity::keystore::check_uid_is_process(st.st_uid).is_ok()
}

/// SEAM-13 INV-ID-58 and the spool rule: a directory this process owns, mode 0700.
fn checked_dir(fd: OwnedFd, what: &str) -> Result<OwnedFd, String> {
    let st = fstat(&fd).map_err(|e| format!("fstat {what}: {e}"))?;
    if !owned(&st) {
        return Err(format!("{what} is not this process's"));
    }
    if st.st_mode & 0o077 != 0 {
        return Err(format!("{what} is not 0700"));
    }
    Ok(fd)
}

const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const BENEATH: ResolveFlags = ResolveFlags::BENEATH
    .union(ResolveFlags::NO_XDEV)
    .union(ResolveFlags::NO_SYMLINKS);

/// One component beneath `parent`: created 0700 when missing, then opened with no symlink, mount crossing or escape.
fn component(parent: &OwnedFd, name: &str) -> Result<OwnedFd, String> {
    match mkdirat(parent, name, Mode::from_raw_mode(0o700)) {
        Ok(()) | Err(rustix::io::Errno::EXIST) => {}
        Err(e) => return Err(format!("create {name}: {e}")),
    }
    let fd = openat2(parent, name, DIR_FLAGS, Mode::empty(), BENEATH)
        .map_err(|e| format!("open {name}: {e}"))?;
    checked_dir(fd, name)
}

/// Opens storage's S1 spool on the pool at `mount`, with `producers` the account's producer directory and `budget` the
/// spool's reservation ([`SPOOL_BUDGET_BYTES`] in service; tests pass less).
///
/// # Errors
/// Why the spool is unavailable (refusal records are then counted, never written).
pub(crate) fn open_spool(
    mount: &Path,
    producers: &Path,
    node: [u8; 16],
    budget: u64,
) -> Result<Spool, String> {
    let root = openat(CWD, mount, DIR_FLAGS, Mode::empty())
        .map_err(|e| format!("open the pool mount: {e}"))?;
    let top = component(&root, SPOOL_TOP)?;
    let dir = component(&top, SPOOL_LEAF)?;
    let prod = openat(CWD, producers, DIR_FLAGS, Mode::empty())
        .map_err(|e| format!("open the producer directory: {e}"))?;
    let prod = checked_dir(prod, "the producer directory")?;
    let owner_ok = |st: &Stat| owned(st);
    let cfg = SpoolConfig {
        node,
        budget,
        skip_names: skip_names(),
        owner_ok: &owner_ok,
    };
    Spool::open(dir, &prod, &cfg).map_err(|e: OpenError| e.to_string())
}

/// Starts the S1 writer over the spool on `mount` (`None`: no pool, so the spool is unavailable). A spool that does not
/// open is one WARN and a writer that counts; a writer thread that cannot start is one ERROR and no writer.
///
/// Also returns the spool's boot (the producer counter `boot-seq`, SEAM-19 §3.9), the `boot_epoch` every live audit
/// source of this process names (KMS 2e (ii-a2), nv-stx3's SEAM-18 ruling of 13 November 2026); `None` when the spool
/// did not open, so no boot epoch is known and the T1 producers that need one refuse.
pub(crate) fn start(
    mount: Option<&Path>,
    producers: &Path,
    node: [u8; 16],
) -> (Option<Arc<S1Audit>>, Option<u32>) {
    let spool = match mount.map(|m| open_spool(m, producers, node, SPOOL_BUDGET_BYTES)) {
        Some(Ok(s)) => {
            tracing::info!(boot = s.boot(), "audit S1: the node spool is open");
            Some(s)
        }
        Some(Err(why)) => {
            tracing::warn!(
                why,
                "audit S1: the node spool is unavailable; refusal records are counted, not written"
            );
            None
        }
        None => {
            tracing::warn!(
                "audit S1: no pool on this node; refusal records are counted, not written"
            );
            None
        }
    };
    // a boot of 0 is never a boot epoch (SEAM-18 `LiveSource.boot_epoch` >= 1)
    let boot = spool.as_ref().map(Spool::boot).filter(|b| *b >= 1);
    let writer = match S1Audit::start(spool, node, super::entropy::OsEntropy::new(), wall_ns) {
        Ok(w) => Some(Arc::new(w)),
        Err(e) => {
            tracing::error!(error = %e, "audit S1: the writer thread did not start; refusals are not recorded");
            None
        }
    };
    (writer, boot)
}

/// The `rpc.request.rejected` occurrence an answered exec request stands for, if its answer was a verified peer's
/// refusal: `CAPABILITY_INVALID`, `NAMESPACE_MISMATCH` or `PERMIT_MISMATCH` (SEAM-08 §7), with the SEAM-20 code it
/// carried and the request's `RequestId`. `None` for any other answer, or one without a registered code or a 16-byte
/// request ID.
pub(crate) fn rejection_of(
    env: &proto::Envelope,
    resp: &proto::ResponseEnvelope,
    peer: [u8; 16],
) -> Option<Rejection> {
    let reason = match RpcStatus::from_wire(resp.status)? {
        RpcStatus::CapabilityInvalid => RpcRejectReason::CapabilityInvalid,
        RpcStatus::NamespaceMismatch => RpcRejectReason::NamespaceMismatch,
        RpcStatus::PermitMismatch => RpcRejectReason::PermitMismatch,
        _ => return None,
    };
    let code = resp
        .error
        .as_ref()
        .and_then(|e| ErrorCode::from_wire(e.code))
        .and_then(ErrorCode::name)?;
    let request_id: [u8; 16] = env.ids.as_ref()?.request_id.as_slice().try_into().ok()?;
    let action = env.service.checked_mul(0x100)?.checked_add(env.method)?;
    Some(Rejection {
        listener: EXEC_LISTENER,
        reason,
        peer,
        peer_role: EXEC_PEER_ROLE,
        action,
        code,
        request_id,
    })
}

/// After an exec answer was sent: a refusal is handed to the S1 writer (one `try_send`, never blocking; §3.7 "Answer
/// first"). Nothing else is read or written.
pub(crate) fn audit_answer(
    s1: &S1Audit,
    env: &proto::Envelope,
    resp: &proto::ResponseEnvelope,
    peer: [u8; 16],
) {
    // SEAM-18 INV-TEL-55: only the RequestId, the verified peer, the reason and the code leave the request; no scope
    if let Some(r) = rejection_of(env, resp, peer) {
        s1.rejected(r);
    }
}
