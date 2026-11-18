//! `keys unseal-share submit --share-fd N` (WP-D3-14 task 5; SEAM-22 §3.14 U2, the member-local officer ceremony;
//! SEAM-17 §3.24.2, a hand-written `keys` verb): one officer unseal share to the node's sealed nv-stx-kms, through
//! `POST /v1/system/kms/unseal-shares` (`system.kms.unseal_shares.create`) on that card's `agent.mgmt`, under the
//! operator's `node.admin` session.
//!
//! - **The share** comes only from the inherited descriptor `--share-fd N` (N ≥ 3: stdin, stdout and stderr never
//!   carry one), read through `/proc/self/fd/N` as `node claim --password-fd` reads its password (no unsafe descriptor
//!   adoption). Never from an argument, the environment or a file path: `--share`, `--share=…` and `--share-file` are
//!   refused without echoing a value (SEAM-17 INV-MGT-37; SEAM-22 INV-KMS-13).
//! - **Exactly** [`OFFICER_SHARE_LEN`] raw bytes (`x ‖ y`, the form nv-stx-kms's own `--share-fd` reads): at most one
//!   byte more is read, and any other length is refused before a connection is opened.
//! - **Held** only in one [`Zeroizing`] buffer, sent from it and wiped once the exchange ends; never printed, logged or
//!   put in an error string. The answer printed is the KMS's progress (`UnsealProgressView`), which carries no share
//!   byte.
//! - **Exit.** A 2xx whose progress holds the share is 0; a share the KMS refused is the refusal's SEAM-20 exit
//!   ([`refusal_exit`]) with its word on stderr; a problem answer is its kind's exit; a lost answer is
//!   `outcome_unknown` (12), never success.
//!
//! `keys unseal-share status` is an ordinary read (`GET /v1/system/kms/status`, `system.kms.status.get`, through the
//! shared GET path); [`status_table`] is its table form.

use std::fs::File;
use std::io::{self, Read, Write};

use nv_stx_errors::map::cli::exit_code;
use nv_stx_errors::{Effect, ErrorKind};
use nv_stx_identity::tls::mgmt::MgmtPin;
use nv_stx_mgmt_api::kms::{
    KmsStatusView, OFFICER_SHARE_LEN, SealStateView, UnsealProgressView, UnsealRefusalView,
};
use nv_stx_mgmt_api::package::UploadClient;
use zeroize::Zeroizing;

use super::{
    EXIT_INTERNAL, EXIT_USAGE, Remote, exchange, print_body, print_identity, problem_exit,
    report_failure, request_error, transport_exit,
};

/// The refusal of a share given on argv (the value is never shown).
pub(crate) const SHARE_ARGUMENT: &str = "a share is never an argument (nor an environment variable or a file path): \
     give its raw bytes on an inherited descriptor with --share-fd N";

/// A `--share-fd` value: a decimal descriptor number, never 0, 1 or 2.
///
/// # Errors
/// A usage message.
pub(crate) fn share_fd(v: &str) -> Result<u32, String> {
    let fd = v
        .parse::<u32>()
        .ok()
        .filter(|_| v.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| "--share-fd takes a file descriptor number".to_owned())?;
    if fd < 3 {
        return Err(format!(
            "--share-fd {fd}: stdin, stdout and stderr never carry a share"
        ));
    }
    Ok(fd)
}

/// The share on descriptor `fd`: exactly [`OFFICER_SHARE_LEN`] bytes, read into one zeroizing buffer (at most one byte
/// more is read, so a longer source is refused without being drained).
///
/// # Errors
/// A message naming the descriptor and the rule, never a byte of what was read.
pub(crate) fn read_share_fd(fd: u32) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut f = File::open(format!("/proc/self/fd/{fd}"))
        .map_err(|e| format!("--share-fd {fd}: {}", e.kind()))?;
    // SEAM-22 INV-KMS-13: one buffer, allocated once at its final capacity, wiped on drop
    let mut buf = Zeroizing::new(vec![0u8; OFFICER_SHARE_LEN.saturating_add(1)]);
    let mut at = 0usize;
    while let Some(rest) = buf.get_mut(at..).filter(|r| !r.is_empty()) {
        match f.read(rest) {
            Ok(0) => break,
            Ok(n) => at = at.saturating_add(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("--share-fd {fd}: {}", e.kind())),
        }
    }
    if at != OFFICER_SHARE_LEN {
        return Err(format!(
            "--share-fd {fd}: a share is exactly {OFFICER_SHARE_LEN} raw bytes"
        ));
    }
    buf.truncate(OFFICER_SHARE_LEN);
    Ok(buf)
}

/// The SEAM-20 §3.26 exit of a progress whose share the KMS refused; `None` when it was held.
pub(crate) fn refusal_exit(refusal: UnsealRefusalView) -> Option<u8> {
    let kind = match refusal {
        UnsealRefusalView::None => return None,
        UnsealRefusalView::MalformedShare | UnsealRefusalView::NotAnOfficer => {
            ErrorKind::InvalidArgument
        }
        UnsealRefusalView::AlreadySubmitted | UnsealRefusalView::AlreadyUnsealed => {
            ErrorKind::StateConflict
        }
        UnsealRefusalView::CommitmentMismatch => ErrorKind::IntegrityFailure,
        UnsealRefusalView::UnsealFailed => ErrorKind::Internal,
    };
    Some(exit_code(kind, Effect::None).unwrap_or(EXIT_INTERNAL))
}

/// The `keys unseal-share status` table: key/value rows STATE, HELD and THRESHOLD. `None` when the body is not exactly
/// the status view, and the raw body is printed instead.
pub(crate) fn status_table(body: &[u8]) -> Option<String> {
    let v: KmsStatusView = serde_json::from_slice(body).ok()?;
    let state = match v.state {
        SealStateView::Sealed => "sealed",
        SealStateView::Unsealed => "unsealed",
    };
    Some(format!(
        "STATE      {state}\nHELD       {}\nTHRESHOLD  {}\n",
        v.held, v.threshold
    ))
}

/// Reads the share from `fd`, sends it to the node and prints the KMS's progress (module docs).
pub(super) fn run(
    r: &Remote,
    pin: MgmtPin,
    client: &UploadClient<'_>,
    fd: u32,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    // the share first: a wrong length or an unreadable descriptor opens no connection
    let share = match read_share_fd(fd) {
        Ok(s) => s,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return EXIT_USAGE;
        }
    };
    let head = match client.unseal_share_head(share.len()) {
        Ok(h) => h,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {}", request_error(e, client.host_header));
            return EXIT_USAGE;
        }
    };
    let answered = exchange(r, pin, &[head.as_bytes(), share.as_slice()]);
    drop(share);
    match answered {
        Ok((status, body)) => {
            print_identity(r, pin, err);
            print_body(r, &body, out);
            if !(200..300).contains(&status) {
                let _ = writeln!(err, "HTTP {status}");
                return problem_exit(&body);
            }
            let Ok(progress) = serde_json::from_slice::<UnsealProgressView>(&body) else {
                let _ = writeln!(err, "nv-stxctl: the answer is not an unseal progress");
                return EXIT_INTERNAL;
            };
            match refusal_exit(progress.refusal) {
                None => 0,
                Some(code) => {
                    let word = serde_json::to_value(progress.refusal)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_owned))
                        .unwrap_or_default();
                    let _ = writeln!(err, "nv-stxctl: the KMS refused the share: {word}");
                    code
                }
            }
        }
        Err(f) => {
            report_failure(r, &f, err);
            // SEAM-20 INV-ERR-14: a lost answer to a submitted share is never success
            transport_exit(&f, true)
        }
    }
}
