//! `nv-stxctl s3 principal|lock|object …` (S2.19 plan slice 5, S3 admin part B): tenant principals, writer locks and
//! object Object Lock state over S3, the operations nv-stx-lb serves on its S3 listener (`SERVED`) and CP-021 parses
//! (`op::classify`), not the management API.
//!
//! | Verb | Request | Signed extra headers | Body | Prints |
//! |---|---|---|---|---|
//! | `principal create --secret-out F` | `POST /?x-nv-stx-principals` | none | none | the principal and its access key ID; the credential goes to F |
//! | `lock acquire <b> <k>` | `POST /b/k?x-nv-stx-lock-acquire` | none | none | the lock and its token (or `--lock-token-out`) |
//! | `lock heartbeat <b> <k>` | `POST /b/k?x-nv-stx-lock-heartbeat` | `x-nv-stx-lock-token` | none | the lock |
//! | `lock release <b> <k>` | `POST /b/k?x-nv-stx-lock-release` | `x-nv-stx-lock-token` | none | the lock |
//! | `lock reconcile <b> <k>` | `POST /b/k?x-nv-stx-lock-reconcile` | `x-nv-stx-lock-token` (the old one) | none | the lock and its new token |
//! | `lock break <b> <k>` | `POST /b/k?x-nv-stx-lock-break` | `x-nv-stx-lock-expected-counter`, `x-nv-stx-lock-reason` | none | the lock |
//! | `object legal-hold get <b> <k>` | `GET /b/k?legal-hold[&versionId=V]` | none | none | `ON` or `OFF` |
//! | `object legal-hold put <b> <k> --status S` | `PUT /b/k?legal-hold[&versionId=V]` | none | a `LegalHold` document | nothing on `200` |
//! | `object retention get <b> <k>` | `GET /b/k?retention[&versionId=V]` | none | none | the mode and the retain-until date |
//! | `object retention put <b> <k> …` | `PUT /b/k?retention[&versionId=V]` | `x-amz-bypass-governance-retention: true` when asked | a `Retention` document | nothing on `200` |
//!
//! Every verb also takes `--endpoint HOST:PORT --sni NAME --ca CA.pem --credentials FILE [--output json]`, with
//! `grant`'s transport, TLS, credentials-file and signing rules ([`super`]): the caller's secret is read only from the
//! 0600 file, never argv or the environment, and nothing signed is printed. A query subresource is sent as `name=`
//! (SigV4's canonical form of `?name`, which CP-021's `op::classify` takes as the flag with an empty value).
//!
//! - The bucket and the key are two positional arguments, checked before any connection (exit 2): the bucket a SEAM-02
//!   `BucketName`, the key a SEAM-02 `ObjectKey` (1 to 1,024 bytes of UTF-8, CP-021's `target` rule), sent byte-exactly
//!   (percent-encoded once, `/` kept, in the path and in the SigV4 canonical request alike). Neither is echoed in a
//!   message. `--version-id` is a canonical SEAM-02 `PublicVersionId` (`null`, or `1` and 26 base32 digits).
//! - **The new credential** (`principal create`): CP-021 answers it once, in the `CreateTenantPrincipalResult` body
//!   (SEAM-07 INV-S3-39's pilot exception). nv-stxctl writes it only to `--secret-out`, a new file created mode 0600
//!   with `O_CREAT|O_EXCL` before the request is sent (`crate::secrets::SecretOut`, the `node claim-info` channel), as
//!   `access_key_id=` and `secret_access_key=` lines, so the file is itself a `--credentials` file. The secret never
//!   reaches stdout, stderr, the agent envelope or a log, and there is no way to print it.
//! - **Lock tokens** are capabilities (SEAM-06 INV-LK-40). One is read only from `--lock-token-file`, a 0600 file the
//!   caller owns (never argv), holding the 280-character text form, or (S2.19 slice 2) from `--lock-token-ssm <name>`,
//!   the same text through the `default_profile`'s `ssm_helper` over a pipe ([`crate::secrets`]); exactly one of the
//!   two. `--credentials-ssm` is the credentials' twin likewise ([`super::credentials_source`]). Acquire and reconcile return one: it is the
//!   documented result on stdout, or with `--lock-token-out F` it goes only to F (new, mode 0600, reserved before the
//!   request is sent), in the form `--lock-token-file` reads. A token is never in an error line.
//! - A break names the fencing counter it breaks (`--expected-counter`, a canonical decimal ≥ 1) and a reason
//!   (`--reason`, 1 to 1,024 printable ASCII bytes with no leading, trailing or doubled space, so the signed value is the
//!   value CP-021 canonicalises).
//! - The legal-hold and retention bodies are built from typed options, in the forms CP-021's `parse_legal_hold` and
//!   `parse_retention` read. `--until` is an RFC 3339 UTC instant (`YYYY-MM-DDTHH:MM:SS[.fraction]Z`, CP-021's
//!   `parse_retain_until` form); `--clear` sends the empty `Retention` (only a GOVERNANCE weakening, which storage
//!   allows with the bypass). `--bypass-governance` sends the signed literal `true` (SEAM-07 INV-S3-26); whether the
//!   bypass is allowed is the server's decision.
//! - An answer outside its form is never printed: it is refused (a mutation's: exit 12, the change may have been made;
//!   a read's: exit 1). Any other answer is `grant`'s one stderr line (status, S3 `<Code>`, `x-nv-stx-error-code`) and
//!   exit code. `principal create` and the lock operations change state that a retry does not simply repeat (a new
//!   principal, a new fencing counter, a consumed token), so their 5xx with no registered code exits 12 like
//!   `grant create`'s. No answer after a mutation was sent is 12 (`outcome_unknown`); after a read, 13.

use std::io::Write;
use std::path::{Path, PathBuf};

use nv_stx_errors::map::cli::exit_code;
use nv_stx_errors::{Effect, ErrorKind};
use nv_stx_mgmt_api::auth::Secret;
use nv_stx_types::id::PrincipalId;
use nv_stx_types::name::{BucketName, ObjectKey};
use nv_stx_types::version::PublicVersionId;
use rustls::pki_types::ServerName;
use zeroize::Zeroizing;

use super::{
    Answer, Credentials, REGION, SERVICE, ToSign, USER_AGENT, amz_date, canonical_query,
    client_config, endpoint, exchange, load_credentials_from, refused_exit, s3_code, sha256_hex,
    sign_v4, uri_encode,
};
use crate::remote::{EXIT_INTERNAL, EXIT_USAGE, OwnerCheck, read_secret_file, transport_exit};
use crate::secrets::{SecretOut, SecretSource};

/// The usage lines.
pub(crate) const USAGE: &str = "usage: nv-stxctl s3 principal create --secret-out <new file> <connection>\n       \
     nv-stxctl s3 lock acquire <bucket> <key> [--lock-token-out <new file>] <connection>\n       \
     nv-stxctl s3 lock heartbeat <bucket> <key> (--lock-token-file <file> | --lock-token-ssm <parameter>) <connection>\n       \
     nv-stxctl s3 lock release <bucket> <key> (--lock-token-file <file> | --lock-token-ssm <parameter>) <connection>\n       \
     nv-stxctl s3 lock reconcile <bucket> <key> (--lock-token-file <file> | --lock-token-ssm <parameter>) [--lock-token-out <new file>] <connection>\n       \
     nv-stxctl s3 lock break <bucket> <key> --expected-counter <n> --reason <text> <connection>\n       \
     nv-stxctl s3 object legal-hold get <bucket> <key> [--version-id <id>] <connection>\n       \
     nv-stxctl s3 object legal-hold put <bucket> <key> --status <ON|OFF> [--version-id <id>] <connection>\n       \
     nv-stxctl s3 object retention get <bucket> <key> [--version-id <id>] <connection>\n       \
     nv-stxctl s3 object retention put <bucket> <key> (--mode <GOVERNANCE|COMPLIANCE> --until <time> | --clear) [--bypass-governance] [--version-id <id>] <connection>\n       \
     <connection>: --endpoint <host>:<port> --sni <name> --ca <ca.pem> --credentials <file> [--output json]\n       \
     (--secret-out: the new principal's credential, written to a new 0600 file in the --credentials form; \
     --lock-token-file: a 0600 file holding a lock token; --lock-token-out: a new 0600 file the returned token goes \
     to instead of stdout; --until: YYYY-MM-DDTHH:MM:SS[.fraction]Z; --credentials: a 0600 file of access_key_id= and \
     secret_access_key= lines; --credentials-ssm <parameter> for --credentials and --lock-token-ssm for \
     --lock-token-file: the same text through the default profile's ssm_helper on the operator host)";

/// The SEAM-06 §3.8 lock token's text length (nv-stx-locks `token::TOKEN_TEXT_LEN`; CP-021 renders no other).
pub(crate) const LOCK_TOKEN_LEN: usize = 280;
/// The longest break reason CP-021 accepts (`adapter::LOCK_BREAK_REASON_MAX`, SEAM-06 §3.11: "≤ 1 KiB").
pub(crate) const REASON_MAX: usize = 1024;

const S3_XMLNS: &str = "http://s3.amazonaws.com/doc/2006-03-01/";
const XML_DECL: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>";
const XML: &str = "application/xml";
const LOCK_TOKEN: &str = "x-nv-stx-lock-token";
const EXPECTED_COUNTER: &str = "x-nv-stx-lock-expected-counter";
const REASON: &str = "x-nv-stx-lock-reason";
const BYPASS: &str = "x-amz-bypass-governance-retention";

/// An Object Lock retention mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Governance,
    Compliance,
}

impl Mode {
    fn text(self) -> &'static str {
        match self {
            Self::Governance => "GOVERNANCE",
            Self::Compliance => "COMPLIANCE",
        }
    }
}

/// A retention to set: a mode and its RFC 3339 retain-until instant, as given (checked by [`is_retain_until`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Retention {
    pub(crate) mode: Mode,
    pub(crate) until: String,
}

/// What a call does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AdminOp {
    /// CreateTenantPrincipal; the new credential goes to `secret_out` only.
    PrincipalCreate { secret_out: PathBuf },
    /// WriterLockAcquire; the token to `token_out` when given, else to stdout.
    LockAcquire { token_out: Option<PathBuf> },
    /// WriterLockHeartbeat with the token `token_file` names (`--lock-token-file`, or S2.19 slice 2's
    /// `--lock-token-ssm`).
    LockHeartbeat { token_file: SecretSource },
    /// WriterLockRelease with the token `token_file` names.
    LockRelease { token_file: SecretSource },
    /// WriterLockReconcile with the old token `token_file` names; the new one as acquire's.
    LockReconcile {
        token_file: SecretSource,
        token_out: Option<PathBuf>,
    },
    /// WriterLockBreak of the lock at `expected_counter`, for `reason`.
    LockBreak {
        expected_counter: u64,
        reason: String,
    },
    /// GetObjectLegalHold of the named version (`None`: the current one).
    LegalHoldGet { version: Option<String> },
    /// PutObjectLegalHold: `on` sets the hold, `false` clears it.
    LegalHoldPut { on: bool, version: Option<String> },
    /// GetObjectRetention.
    RetentionGet { version: Option<String> },
    /// PutObjectRetention: `None` clears the retention; `bypass` asks for the GOVERNANCE bypass.
    RetentionPut {
        retention: Option<Retention>,
        bypass: bool,
        version: Option<String>,
    },
}

impl AdminOp {
    fn label(&self) -> &'static str {
        match self {
            Self::PrincipalCreate { .. } => "principal create",
            Self::LockAcquire { .. } => "lock acquire",
            Self::LockHeartbeat { .. } => "lock heartbeat",
            Self::LockRelease { .. } => "lock release",
            Self::LockReconcile { .. } => "lock reconcile",
            Self::LockBreak { .. } => "lock break",
            Self::LegalHoldGet { .. } => "object legal-hold get",
            Self::LegalHoldPut { .. } => "object legal-hold put",
            Self::RetentionGet { .. } => "object retention get",
            Self::RetentionPut { .. } => "object retention put",
        }
    }

    /// Whether the operation changes state (a lost answer is then `outcome_unknown`, 12).
    fn mutation(&self) -> bool {
        !matches!(self, Self::LegalHoldGet { .. } | Self::RetentionGet { .. })
    }

    /// Whether a retry does not simply repeat it, so a 5xx with no registered code may have committed (exit 12).
    fn not_idempotent(&self) -> bool {
        !matches!(
            self,
            Self::LegalHoldGet { .. }
                | Self::LegalHoldPut { .. }
                | Self::RetentionGet { .. }
                | Self::RetentionPut { .. }
        )
    }

    /// Whether a success answer carries a lock token.
    fn returns_token(&self) -> bool {
        matches!(self, Self::LockAcquire { .. } | Self::LockReconcile { .. })
    }

    /// The file a returned token goes to, if any.
    fn token_out(&self) -> Option<&Path> {
        match self {
            Self::LockAcquire { token_out } | Self::LockReconcile { token_out, .. } => {
                token_out.as_deref()
            }
            _ => None,
        }
    }

    /// The source the presented token is read from, if any.
    fn token_file(&self) -> Option<&SecretSource> {
        match self {
            Self::LockHeartbeat { token_file }
            | Self::LockRelease { token_file }
            | Self::LockReconcile { token_file, .. } => Some(token_file),
            _ => None,
        }
    }

    fn version(&self) -> Option<&str> {
        match self {
            Self::LegalHoldGet { version }
            | Self::LegalHoldPut { version, .. }
            | Self::RetentionGet { version }
            | Self::RetentionPut { version, .. } => version.as_deref(),
            _ => None,
        }
    }
}

/// A parsed invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AdminCall {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) sni: String,
    pub(crate) ca: PathBuf,
    /// `--credentials <file>` or `--credentials-ssm <name>` (S2.19 slice 2).
    pub(crate) credentials: SecretSource,
    /// The bucket and the key; `None` for `principal create` (the service path).
    pub(crate) target: Option<(String, String)>,
    pub(crate) op: AdminOp,
    pub(crate) json: bool,
}

/// Whether `argv` is one of this module's verbs.
pub(crate) fn is_admin_b(argv: &[&str]) -> bool {
    matches!(argv, ["s3", "principal" | "lock" | "object", ..])
}

/// The verbs, before their options are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verb {
    PrincipalCreate,
    LockAcquire,
    LockHeartbeat,
    LockRelease,
    LockReconcile,
    LockBreak,
    LegalHoldGet,
    LegalHoldPut,
    RetentionGet,
    RetentionPut,
}

impl Verb {
    fn label(self) -> &'static str {
        match self {
            Self::PrincipalCreate => "principal create",
            Self::LockAcquire => "lock acquire",
            Self::LockHeartbeat => "lock heartbeat",
            Self::LockRelease => "lock release",
            Self::LockReconcile => "lock reconcile",
            Self::LockBreak => "lock break",
            Self::LegalHoldGet => "object legal-hold get",
            Self::LegalHoldPut => "object legal-hold put",
            Self::RetentionGet => "object retention get",
            Self::RetentionPut => "object retention put",
        }
    }

    /// The options this verb owns, each taking a value.
    fn own(self) -> &'static [&'static str] {
        match self {
            Self::PrincipalCreate => &["--secret-out"],
            Self::LockAcquire => &["--lock-token-out"],
            Self::LockHeartbeat | Self::LockRelease => &["--lock-token-file", "--lock-token-ssm"],
            Self::LockReconcile => &["--lock-token-file", "--lock-token-ssm", "--lock-token-out"],
            Self::LockBreak => &["--expected-counter", "--reason"],
            Self::LegalHoldGet | Self::RetentionGet => &["--version-id"],
            Self::LegalHoldPut => &["--status", "--version-id"],
            Self::RetentionPut => &["--mode", "--until", "--version-id"],
        }
    }

    /// The switches this verb owns (no value).
    fn switches(self) -> &'static [&'static str] {
        match self {
            Self::RetentionPut => &["--clear", "--bypass-governance"],
            _ => &[],
        }
    }

    /// Whether it acts on a bucket and key.
    fn targeted(self) -> bool {
        self != Self::PrincipalCreate
    }
}

const COMMON: [&str; 6] = [
    "--endpoint",
    "--sni",
    "--ca",
    "--credentials",
    "--credentials-ssm",
    "--output",
];

/// A canonical decimal of at least 1 that fits a `u64` (no sign, no leading zero): CP-021's `expected_counter` rule.
fn counter(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 20 || s.starts_with('0') || !s.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    s.parse::<u64>().ok()
}

/// A break reason CP-021's `lock_reason` takes unchanged and SigV4 canonicalises to itself: 1 to [`REASON_MAX`] bytes
/// of printable ASCII, no leading or trailing space and no run of two spaces.
pub(crate) fn is_reason(s: &str) -> bool {
    (1..=REASON_MAX).contains(&s.len())
        && s.bytes().all(|c| (0x20..=0x7e).contains(&c))
        && !s.starts_with(' ')
        && !s.ends_with(' ')
        && !s.contains("  ")
}

/// A lock token's text form: exactly [`LOCK_TOKEN_LEN`] base64url characters.
pub(crate) fn is_lock_token(s: &str) -> bool {
    s.len() == LOCK_TOKEN_LEN
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

/// An RFC 3339 UTC instant as CP-021's `parse_retain_until` takes it, upper-case only:
/// `YYYY-MM-DDTHH:MM:SS[.fraction]Z`, years 1970 to 9999, a real date and time, 1 to 9 fraction digits.
pub(crate) fn is_retain_until(s: &str) -> bool {
    let b = s.as_bytes();
    let num = |from: usize, to: usize| -> Option<u32> {
        let d = b.get(from..to)?;
        if d.iter().all(u8::is_ascii_digit) {
            std::str::from_utf8(d).ok()?.parse().ok()
        } else {
            None
        }
    };
    let at = |i: usize, c: u8| b.get(i) == Some(&c);
    if !(at(4, b'-') && at(7, b'-') && at(10, b'T') && at(13, b':') && at(16, b':')) {
        return false;
    }
    let (Some(y), Some(mo), Some(d), Some(h), Some(mi), Some(sec)) = (
        num(0, 4),
        num(5, 7),
        num(8, 10),
        num(11, 13),
        num(14, 16),
        num(17, 19),
    ) else {
        return false;
    };
    let rest = b.get(19..).unwrap_or_default();
    let zone = match rest.strip_prefix(b".") {
        Some(f) => {
            let n = f.iter().take_while(|c| c.is_ascii_digit()).count();
            if !(1..=9).contains(&n) {
                return false;
            }
            f.get(n..).unwrap_or_default()
        }
        None => rest,
    };
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days = match mo {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    zone == b"Z" && y >= 1970 && (1..=days).contains(&d) && h <= 23 && mi <= 59 && sec <= 59
}

/// [`parse_argv_with`] with no SSM helper.
///
/// # Errors
/// A usage message; nothing is read or sent.
#[cfg(test)]
pub(crate) fn parse_argv(argv: &[&str]) -> Result<AdminCall, String> {
    parse_argv_with(argv, None)
}

/// Parses `s3 principal|lock|object …`. No file is read: [`run`] reads the token file and reserves the output files
/// before any connection.
///
/// # Errors
/// A usage message that never echoes the bucket, the key or the reason; nothing is read or sent.
pub(crate) fn parse_argv_with(argv: &[&str], helper: Option<&Path>) -> Result<AdminCall, String> {
    let (verb, rest) = match argv {
        ["s3", "principal", "create", rest @ ..] => (Verb::PrincipalCreate, rest),
        ["s3", "lock", "acquire", rest @ ..] => (Verb::LockAcquire, rest),
        ["s3", "lock", "heartbeat", rest @ ..] => (Verb::LockHeartbeat, rest),
        ["s3", "lock", "release", rest @ ..] => (Verb::LockRelease, rest),
        ["s3", "lock", "reconcile", rest @ ..] => (Verb::LockReconcile, rest),
        ["s3", "lock", "break", rest @ ..] => (Verb::LockBreak, rest),
        ["s3", "object", "legal-hold", "get", rest @ ..] => (Verb::LegalHoldGet, rest),
        ["s3", "object", "legal-hold", "put", rest @ ..] => (Verb::LegalHoldPut, rest),
        ["s3", "object", "retention", "get", rest @ ..] => (Verb::RetentionGet, rest),
        ["s3", "object", "retention", "put", rest @ ..] => (Verb::RetentionPut, rest),
        _ => {
            return Err(
                "s3 takes principal create, lock acquire|heartbeat|release|reconcile|break, object legal-hold \
                 get|put or object retention get|put"
                    .to_owned(),
            );
        }
    };
    let label = verb.label();
    let mut flags: Vec<(&str, Option<&str>)> = Vec::new();
    let mut positional: Vec<&str> = Vec::new();
    let mut it = rest.iter();
    while let Some(&tok) = it.next() {
        if tok.starts_with("--") {
            let switch = verb.switches().contains(&tok);
            if !switch && !verb.own().contains(&tok) && !COMMON.contains(&tok) {
                return Err(format!("{label}: unknown argument {tok}"));
            }
            if flags.iter().any(|(f, _)| *f == tok) {
                return Err(format!("{label}: {tok} given twice"));
            }
            let value = if switch {
                None
            } else {
                Some(
                    *it.next()
                        .ok_or_else(|| format!("{label}: {tok} needs a value"))?,
                )
            };
            flags.push((tok, value));
        } else {
            positional.push(tok);
        }
    }
    let find = |f: &str| flags.iter().find(|(n, _)| *n == f).and_then(|(_, v)| *v);
    let has = |f: &str| flags.iter().any(|(n, _)| *n == f);
    let get = |f: &str| find(f).ok_or_else(|| format!("{label}: {f} is required"));
    let (host, port) = endpoint(get("--endpoint")?)
        .ok_or_else(|| format!("{label}: --endpoint must be <host>:<port>"))?;
    let sni = get("--sni")?;
    if !matches!(ServerName::try_from(sni), Ok(ServerName::DnsName(_))) {
        return Err(format!(
            "{label}: --sni must be a DNS name (the S3 endpoint's name)"
        ));
    }
    let target = match (verb.targeted(), positional.as_slice()) {
        (false, []) => None,
        (false, _) => return Err(format!("{label}: takes no bucket or key")),
        (true, [bucket, key]) => {
            // bucket and key are customer data: no message echoes them (SEAM-02 INV-DM-34)
            BucketName::new(bucket)
                .map_err(|_| format!("{label}: the bucket name is not a valid bucket name"))?;
            ObjectKey::from_wire_bytes(key.as_bytes())
                .map_err(|_| format!("{label}: the key must be 1 to 1024 bytes of UTF-8"))?;
            Some(((*bucket).to_owned(), (*key).to_owned()))
        }
        (true, _) => {
            return Err(format!("{label}: takes exactly a bucket name and a key"));
        }
    };
    let version = find("--version-id")
        .map(|v| {
            v.parse::<PublicVersionId>()
                .map(|_| v.to_owned())
                .map_err(|_| {
                    format!(
                        "{label}: --version-id must be a version ID (null, or 1 and 26 base32 digits)"
                    )
                })
        })
        .transpose()?;
    // S2.19 slice 2: the presented lock token from a 0600 file or the operator host's SSM helper, exactly one
    let lock_token = || -> Result<SecretSource, String> {
        crate::secrets::source(
            "--lock-token-file",
            find("--lock-token-file"),
            "--lock-token-ssm",
            find("--lock-token-ssm"),
            helper,
        )
        .map_err(|e| format!("{label}: {e}"))?
        .ok_or_else(|| {
            format!(
                "{label}: --lock-token-file is required (a 0600 file), or --lock-token-ssm <parameter> instead"
            )
        })
    };
    let op = match verb {
        Verb::PrincipalCreate => AdminOp::PrincipalCreate {
            secret_out: PathBuf::from(get("--secret-out")?),
        },
        Verb::LockAcquire => AdminOp::LockAcquire {
            token_out: find("--lock-token-out").map(PathBuf::from),
        },
        Verb::LockHeartbeat => AdminOp::LockHeartbeat {
            token_file: lock_token()?,
        },
        Verb::LockRelease => AdminOp::LockRelease {
            token_file: lock_token()?,
        },
        Verb::LockReconcile => AdminOp::LockReconcile {
            token_file: lock_token()?,
            token_out: find("--lock-token-out").map(PathBuf::from),
        },
        Verb::LockBreak => AdminOp::LockBreak {
            expected_counter: counter(get("--expected-counter")?).ok_or_else(|| {
                format!("{label}: --expected-counter must be a fencing counter (a decimal of at least 1)")
            })?,
            reason: {
                let r = get("--reason")?;
                if !is_reason(r) {
                    return Err(format!(
                        "{label}: --reason must be 1 to {REASON_MAX} printable ASCII bytes, with no leading, \
                         trailing or doubled space"
                    ));
                }
                r.to_owned()
            },
        },
        Verb::LegalHoldGet => AdminOp::LegalHoldGet { version },
        Verb::LegalHoldPut => AdminOp::LegalHoldPut {
            on: match get("--status")? {
                "ON" => true,
                "OFF" => false,
                _ => return Err(format!("{label}: --status must be ON or OFF")),
            },
            version,
        },
        Verb::RetentionGet => AdminOp::RetentionGet { version },
        Verb::RetentionPut => {
            let mode = match find("--mode") {
                None => None,
                Some("GOVERNANCE") => Some(Mode::Governance),
                Some("COMPLIANCE") => Some(Mode::Compliance),
                Some(_) => {
                    return Err(format!("{label}: --mode must be GOVERNANCE or COMPLIANCE"));
                }
            };
            let until = find("--until");
            if until.is_some_and(|u| !is_retain_until(u)) {
                return Err(format!(
                    "{label}: --until must be an RFC 3339 UTC time, YYYY-MM-DDTHH:MM:SS[.fraction]Z"
                ));
            }
            let retention = match (mode, until, has("--clear")) {
                (Some(mode), Some(until), false) => Some(Retention {
                    mode,
                    until: until.to_owned(),
                }),
                (None, None, true) => None,
                _ => {
                    return Err(format!(
                        "{label}: a retention is --mode with --until, or --clear alone"
                    ));
                }
            };
            AdminOp::RetentionPut {
                retention,
                bypass: has("--bypass-governance"),
                version,
            }
        }
    };
    let json = match find("--output") {
        None | Some("table") => false,
        Some("json") => true,
        Some(_) => return Err(format!("{label}: --output must be table or json")),
    };
    Ok(AdminCall {
        host,
        port,
        sni: sni.to_owned(),
        ca: PathBuf::from(get("--ca")?),
        credentials: super::credentials_source(
            label,
            find("--credentials"),
            find("--credentials-ssm"),
            helper,
        )?,
        target,
        op,
        json,
    })
}

/// The lock token in `path` ([`read_secret_file`]'s rules: a regular 0600 file the caller owns), one trailing newline
/// allowed.
///
/// # Errors
/// A message naming the file, never its content.
pub(crate) fn load_lock_token(path: &Path, owned: &OwnerCheck) -> Result<Secret, String> {
    let text = Zeroizing::new(read_secret_file(path, owned)?);
    lock_token_text(&text, &path.display().to_string())
}

/// The lock token `src` names: [`load_lock_token`] for a file; for `--lock-token-ssm` (S2.19 slice 2) the profile's
/// `ssm_helper` reads it over a pipe ([`crate::secrets::fetch`]), under the same content rule.
///
/// # Errors
/// A message naming the file or the parameter, never its content.
pub(crate) fn load_lock_token_from(
    src: &SecretSource,
    owned: &OwnerCheck,
) -> Result<Secret, String> {
    match src {
        SecretSource::File(path) => load_lock_token(path, owned),
        SecretSource::Ssm(r) => {
            let value = crate::secrets::fetch(r)?;
            // `fetch` holds the value to UTF-8
            lock_token_text(std::str::from_utf8(&value.0).unwrap_or(""), &src.shown())
        }
    }
}

/// The lock token `text` holds, one trailing newline allowed; `shown` names its source in the refusal.
fn lock_token_text(text: &str, shown: &str) -> Result<Secret, String> {
    let token = text.strip_suffix('\n').unwrap_or(text);
    if is_lock_token(token) {
        Ok(Secret::new(token))
    } else {
        Err(format!(
            "{shown} must hold one lock token ({LOCK_TOKEN_LEN} base64url characters)"
        ))
    }
}

/// The `LegalHold` document for `on` (the form CP-021's `parse_legal_hold` reads and GetObjectLegalHold renders).
pub(crate) fn legal_hold_body(on: bool) -> Vec<u8> {
    format!(
        "{XML_DECL}<LegalHold xmlns=\"{S3_XMLNS}\"><Status>{}</Status></LegalHold>",
        if on { "ON" } else { "OFF" }
    )
    .into_bytes()
}

/// The `Retention` document for `r` (`None`: the empty document, which clears it), the form CP-021's `parse_retention`
/// reads.
pub(crate) fn retention_body(r: Option<&Retention>) -> Vec<u8> {
    let inner = r.map_or_else(String::new, |r| {
        format!(
            "<Mode>{}</Mode><RetainUntilDate>{}</RetainUntilDate>",
            r.mode.text(),
            r.until
        )
    });
    format!("{XML_DECL}<Retention xmlns=\"{S3_XMLNS}\">{inner}</Retention>").into_bytes()
}

/// The request body of `op`: a put's built document; empty otherwise.
pub(crate) fn body_of(op: &AdminOp) -> Vec<u8> {
    match op {
        AdminOp::LegalHoldPut { on, .. } => legal_hold_body(*on),
        AdminOp::RetentionPut { retention, .. } => retention_body(retention.as_ref()),
        _ => Vec::new(),
    }
}

/// The method and the query subresource (sent as `name=`) of `op`.
fn shape(op: &AdminOp) -> (&'static str, &'static str) {
    match op {
        AdminOp::PrincipalCreate { .. } => ("POST", "x-nv-stx-principals"),
        AdminOp::LockAcquire { .. } => ("POST", "x-nv-stx-lock-acquire"),
        AdminOp::LockHeartbeat { .. } => ("POST", "x-nv-stx-lock-heartbeat"),
        AdminOp::LockRelease { .. } => ("POST", "x-nv-stx-lock-release"),
        AdminOp::LockReconcile { .. } => ("POST", "x-nv-stx-lock-reconcile"),
        AdminOp::LockBreak { .. } => ("POST", "x-nv-stx-lock-break"),
        AdminOp::LegalHoldGet { .. } => ("GET", "legal-hold"),
        AdminOp::LegalHoldPut { .. } => ("PUT", "legal-hold"),
        AdminOp::RetentionGet { .. } => ("GET", "retention"),
        AdminOp::RetentionPut { .. } => ("PUT", "retention"),
    }
}

/// The request for `c` at `amz_date`, signed with `creds` (`grant`'s shape: path-style, the signed headers `host`,
/// `x-amz-content-sha256` and `x-amz-date`, plus the operation's own: the lock token, a break's counter and reason, the
/// bypass), with `body` after the head. `token` is the presented lock token of a heartbeat, release or reconcile. The
/// bytes hold the `Authorization` header and any token, so they are wiped on drop: never print them.
pub(crate) fn request(
    c: &AdminCall,
    creds: &Credentials,
    amz_date: &str,
    body: &[u8],
    token: Option<&Secret>,
) -> Zeroizing<Vec<u8>> {
    let (method, sub) = shape(&c.op);
    let mut query: Vec<(&str, &str)> = vec![(sub, "")];
    if let Some(v) = c.op.version() {
        query.push(("versionId", v));
    }
    let path = c
        .target
        .as_ref()
        .map_or_else(|| "/".to_owned(), |(b, k)| format!("/{b}/{k}"));
    let host = format!("{}:{}", c.sni, c.port);
    let payload = sha256_hex(body);
    // extra signed headers, names lowercase (the wire and the signature alike)
    let mut extra: Vec<(&str, Zeroizing<String>)> = Vec::new();
    if let Some(t) = token {
        extra.push((LOCK_TOKEN, Zeroizing::new(t.expose().to_owned())));
    }
    match &c.op {
        AdminOp::LockBreak {
            expected_counter,
            reason,
        } => {
            extra.push((
                EXPECTED_COUNTER,
                Zeroizing::new(expected_counter.to_string()),
            ));
            extra.push((REASON, Zeroizing::new(reason.clone())));
        }
        AdminOp::RetentionPut { bypass: true, .. } => {
            extra.push((BYPASS, Zeroizing::new("true".to_owned())));
        }
        _ => {}
    }
    let mut signed: Vec<(&str, &str)> = vec![
        ("host", &host),
        ("x-amz-content-sha256", &payload),
        ("x-amz-date", amz_date),
    ];
    signed.extend(extra.iter().map(|(n, v)| (*n, v.as_str())));
    let auth = Zeroizing::new(sign_v4(
        &ToSign {
            method,
            path: &path,
            query: &query,
            headers: &signed,
            payload_sha256: &payload,
        },
        creds,
        REGION,
        SERVICE,
        amz_date,
    ));
    let mut out = Zeroizing::new(Vec::with_capacity(1024 + body.len()));
    let _ = write!(
        out,
        "{method} {}?{} HTTP/1.1\r\nHost: {host}\r\nx-amz-date: {amz_date}\r\nx-amz-content-sha256: {payload}\r\n",
        uri_encode(&path, true),
        canonical_query(&query),
    );
    for (n, v) in &extra {
        let _ = write!(out, "{n}: {}\r\n", v.as_str());
    }
    let _ = write!(out, "Authorization: {}\r\n", auth.as_str());
    if !body.is_empty() {
        let _ = write!(out, "Content-Type: {XML}\r\n");
    }
    let _ = write!(
        out,
        "Content-Length: {}\r\nUser-Agent: {USER_AGENT}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    out.extend_from_slice(body);
    out
}

/// A writer lock as an answer names it (SEAM-06 §3.13's response fields).
pub(crate) struct Lock {
    pub(crate) state: &'static str,
    pub(crate) fencing_counter: u64,
    pub(crate) namespace_epoch: u64,
    pub(crate) heartbeat_seq: u64,
    /// Acquire's and reconcile's token.
    pub(crate) token: Option<Secret>,
}

impl std::fmt::Debug for Lock {
    // SEAM-06 INV-LK-40: a lock token never reaches Debug output
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lock")
            .field("state", &self.state)
            .field("fencing_counter", &self.fencing_counter)
            .field("namespace_epoch", &self.namespace_epoch)
            .field("heartbeat_seq", &self.heartbeat_seq)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// A created principal: its ID and access key ID, and the secret, held wiped and redacted.
pub(crate) struct Created {
    pub(crate) principal: String,
    pub(crate) access_key_id: String,
    pub(crate) secret: Zeroizing<String>,
}

impl std::fmt::Debug for Created {
    // the secret never reaches Debug output (SEAM-07 INV-S3-39)
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Created")
            .field("principal", &self.principal)
            .field("access_key_id", &self.access_key_id)
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// What an answer means.
#[derive(Debug)]
pub(crate) enum Outcome {
    /// CreateTenantPrincipal's result.
    Created(Created),
    /// A writer-lock operation's result.
    Lock(Lock),
    /// A put with nothing to print.
    Done,
    /// GetObjectLegalHold: `true` for `ON`.
    LegalHold(bool),
    /// GetObjectRetention: the mode and the retain-until instant, as received (checked).
    Retention { mode: Mode, until: String },
}

/// The text between `<tag>` and `</tag>` at the start of `s`, and what follows it.
fn element<'a>(s: &'a str, tag: &str) -> Option<(&'a str, &'a str)> {
    let rest = s.strip_prefix(&format!("<{tag}>"))?;
    rest.split_once(&format!("</{tag}>"))
}

/// The content of a document's root `tag` (after an optional XML declaration; the root bare or with the S3 namespace),
/// with nothing after it.
fn root<'a>(body: &'a str, tag: &str) -> Option<&'a str> {
    let s = body.strip_prefix(XML_DECL).unwrap_or(body);
    let s = s
        .strip_prefix(&format!("<{tag} xmlns=\"{S3_XMLNS}\">"))
        .or_else(|| s.strip_prefix(&format!("<{tag}>")))?;
    s.strip_suffix(&format!("</{tag}>"))
}

/// A canonical decimal (no sign, no leading zero but `0` itself) that fits a `u64`.
fn decimal(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse::<u64>().ok()
}

/// CreateTenantPrincipal's document, exactly as CP-021 renders it: the principal a SEAM-02 `PrincipalId`, the access key
/// ID `NX` and 18 letters or digits, the secret 1 to 128 base64 characters.
fn created(body: &[u8]) -> Option<Created> {
    let s = std::str::from_utf8(body).ok()?;
    let s = s.strip_prefix(XML_DECL)?;
    let s = root(s, "CreateTenantPrincipalResult")?;
    let (principal, s) = element(s, "Principal")?;
    let (akid, s) = element(s, "AccessKeyId")?;
    let (secret, s) = element(s, "SecretAccessKey")?;
    PrincipalId::parse_text(principal).ok()?;
    let akid_ok = akid.len() == 20
        && akid.starts_with("NX")
        && akid.bytes().all(|c| c.is_ascii_alphanumeric());
    let secret_ok = (1..=128).contains(&secret.len())
        && secret
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'='));
    (s.is_empty() && akid_ok && secret_ok).then(|| Created {
        principal: principal.to_owned(),
        access_key_id: akid.to_owned(),
        secret: Zeroizing::new(secret.to_owned()),
    })
}

/// A `WriterLockResult` for `op`: the state the operation leaves (acquire, heartbeat and reconcile `active`; release and
/// break `released`), the three counters, and a token exactly when the operation returns one.
fn lock_result(op: &AdminOp, body: &[u8]) -> Option<Lock> {
    let s = std::str::from_utf8(body).ok()?;
    let s = root(s, "WriterLockResult")?;
    let (state, s) = element(s, "State")?;
    let (counter, s) = element(s, "FencingCounter")?;
    let (epoch, s) = element(s, "NamespaceEpoch")?;
    let (seq, s) = element(s, "HeartbeatSeq")?;
    let token = match element(s, "LockToken") {
        Some((t, "")) if is_lock_token(t) => Some(Secret::new(t)),
        None if s.is_empty() => None,
        _ => return None,
    };
    let want = if matches!(op, AdminOp::LockRelease { .. } | AdminOp::LockBreak { .. }) {
        "released"
    } else {
        "active"
    };
    if state != want || token.is_some() != op.returns_token() {
        return None;
    }
    Some(Lock {
        state: want,
        fencing_counter: decimal(counter)?,
        namespace_epoch: decimal(epoch)?,
        heartbeat_seq: decimal(seq)?,
        token,
    })
}

/// A `LegalHold` document: `true` for `ON`.
fn legal_hold(body: &[u8]) -> Option<bool> {
    let s = std::str::from_utf8(body).ok()?;
    match element(root(s, "LegalHold")?, "Status")? {
        ("ON", "") => Some(true),
        ("OFF", "") => Some(false),
        _ => None,
    }
}

/// A `Retention` document: the mode and the retain-until instant.
fn retention(body: &[u8]) -> Option<(Mode, String)> {
    let s = std::str::from_utf8(body).ok()?;
    let (mode, s) = element(root(s, "Retention")?, "Mode")?;
    let (until, s) = element(s, "RetainUntilDate")?;
    let mode = match mode {
        "GOVERNANCE" => Mode::Governance,
        "COMPLIANCE" => Mode::Compliance,
        _ => return None,
    };
    (s.is_empty() && is_retain_until(until)).then(|| (mode, until.to_owned()))
}

/// The refusal of a non-2xx answer: `grant`'s one stderr line (the status, the well-formed S3 `<Code>` and
/// `x-nv-stx-error-code` only, never other body text) and its exit. `unknown_5xx`: the operation may have committed
/// behind a 5xx that names no registered code (`grant create`'s rule, exit 12); `SlowDown` alone is refused before any
/// work (11).
fn refused(a: &Answer, unknown_5xx: bool) -> (u8, String) {
    let s = a.status;
    let header = a.error_code.as_deref().filter(|c| {
        (1..=64).contains(&c.len())
            && c.bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    });
    let code = s3_code(&a.body);
    let mut line = format!("HTTP {s}");
    if let Some(c) = code {
        line.push_str(&format!(", Code {c}"));
    }
    if let Some(c) = header {
        line.push_str(&format!(", x-nv-stx-error-code {c}"));
    }
    // SEAM-20 INV-ERR-14: S3 renders outcome_unknown, internal and integrity_failure all as 500, and a 502/503/504 may
    // come after dispatch, so a non-idempotent operation's 5xx without a registered code is reconciled, never retried
    let unknown = unknown_5xx
        && (500..=599).contains(&s)
        && s != 501
        && header
            .and_then(nv_stx_errors::registry::lookup_name)
            .is_none()
        && code != Some("SlowDown");
    let exit = if unknown {
        exit_code(ErrorKind::Internal, Effect::Unknown).unwrap_or(EXIT_INTERNAL)
    } else if code == Some("SlowDown") && header.is_none() {
        exit_code(ErrorKind::Overloaded, Effect::None).unwrap_or(EXIT_INTERNAL)
    } else {
        refused_exit(s, header)
    };
    (exit, line)
}

/// What an answer means for `op`, or `Err((exit, line))` with one stderr line. A mutation's 2xx outside its form may
/// have committed (exit 12); a read's is exit 1.
pub(crate) fn classify(op: &AdminOp, a: &Answer) -> Result<Outcome, (u8, String)> {
    // SEAM-20 INV-ERR-14: a mutation answered outside its form may have committed (effect unknown)
    let unknown = |what: &str| {
        (
            exit_code(ErrorKind::Internal, Effect::Unknown).unwrap_or(EXIT_INTERNAL),
            format!(
                "HTTP {} is not {what} (the change may have been made)",
                a.status
            ),
        )
    };
    let unexpected = |what: &str| (EXIT_INTERNAL, format!("HTTP {} is not {what}", a.status));
    if !(200..300).contains(&a.status) {
        return Err(refused(a, op.not_idempotent()));
    }
    let ok = a.status == 200;
    match op {
        AdminOp::PrincipalCreate { .. } => created(&a.body)
            .filter(|_| ok)
            .map(Outcome::Created)
            .ok_or_else(|| unknown("a CreateTenantPrincipalResult")),
        AdminOp::LockAcquire { .. }
        | AdminOp::LockHeartbeat { .. }
        | AdminOp::LockRelease { .. }
        | AdminOp::LockReconcile { .. }
        | AdminOp::LockBreak { .. } => lock_result(op, &a.body)
            .filter(|_| ok)
            .map(Outcome::Lock)
            .ok_or_else(|| unknown("this operation's WriterLockResult")),
        AdminOp::LegalHoldPut { .. } | AdminOp::RetentionPut { .. } => (ok && a.body.is_empty())
            .then_some(Outcome::Done)
            .ok_or_else(|| unknown("the expected answer")),
        AdminOp::LegalHoldGet { .. } => legal_hold(&a.body)
            .filter(|_| ok)
            .map(Outcome::LegalHold)
            .ok_or_else(|| unexpected("a LegalHold document")),
        AdminOp::RetentionGet { .. } => retention(&a.body)
            .filter(|_| ok)
            .map(|(mode, until)| Outcome::Retention { mode, until })
            .ok_or_else(|| unexpected("a Retention document")),
    }
}

/// The lock's fields, without its token.
fn lock_json(l: &Lock) -> serde_json::Map<String, serde_json::Value> {
    let mut m = serde_json::Map::new();
    m.insert("state".to_owned(), l.state.into());
    m.insert("fencing_counter".to_owned(), l.fencing_counter.into());
    m.insert("namespace_epoch".to_owned(), l.namespace_epoch.into());
    m.insert("heartbeat_seq".to_owned(), l.heartbeat_seq.into());
    m
}

/// Prints a success. `saved` is the file the secret or token went to, if any: then that value is never printed.
fn print(o: &Outcome, json: bool, saved: Option<&Path>, out: &mut impl Write) {
    match o {
        Outcome::Created(c) => {
            // SEAM-07 INV-S3-39: the secret is never printed; only the identifiers and where the credential went
            let path = saved.map(|p| p.display().to_string()).unwrap_or_default();
            if json {
                let doc = serde_json::json!({
                    "principal": c.principal,
                    "access_key_id": c.access_key_id,
                    "secret_out": path,
                });
                let _ = writeln!(out, "{doc}");
            } else {
                let _ = writeln!(out, "{}\t{}", c.principal, c.access_key_id);
            }
        }
        Outcome::Lock(l) => {
            // SEAM-06 INV-LK-40: the token is printed only as acquire's or reconcile's documented result, and never
            // when it went to --lock-token-out
            let token = l.token.as_ref().filter(|_| saved.is_none());
            if json {
                let mut m = lock_json(l);
                if let Some(t) = token {
                    m.insert("lock_token".to_owned(), t.expose().into());
                }
                if let Some(p) = saved {
                    m.insert("lock_token_out".to_owned(), p.display().to_string().into());
                }
                let _ = writeln!(out, "{}", serde_json::Value::Object(m));
            } else {
                let mut line = format!(
                    "{}\t{}\t{}\t{}",
                    l.state, l.fencing_counter, l.namespace_epoch, l.heartbeat_seq
                );
                if let Some(t) = token {
                    line.push('\t');
                    line.push_str(t.expose());
                }
                let _ = writeln!(out, "{line}");
            }
        }
        Outcome::Done => {}
        Outcome::LegalHold(on) => {
            let status = if *on { "ON" } else { "OFF" };
            if json {
                let _ = writeln!(out, "{}", serde_json::json!({ "status": status }));
            } else {
                let _ = writeln!(out, "{status}");
            }
        }
        Outcome::Retention { mode, until } => {
            if json {
                let doc = serde_json::json!({ "mode": mode.text(), "retain_until": until });
                let _ = writeln!(out, "{doc}");
            } else {
                let _ = writeln!(out, "{}\t{until}", mode.text());
            }
        }
    }
}

/// Reserves `path` for a secret or a token before the request is sent ([`SecretOut`]: a new 0600 file, removed again
/// unless written).
fn reserve(flag: &str, path: &Path) -> Result<SecretOut, String> {
    SecretOut::create(path).map_err(|_| {
        format!(
            "{flag} {}: cannot create a new file (an existing path is refused); nothing was sent",
            path.display()
        )
    })
}

/// Runs `c`, the credentials and token files' owner checked by `owned`.
pub(crate) fn run(
    c: &AdminCall,
    owned: &OwnerCheck,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let label = c.op.label();
    let usage = |err: &mut dyn Write, e: &str| {
        let _ = writeln!(err, "nv-stxctl: {label}: {e}");
        EXIT_USAGE
    };
    // every local input is checked before any connection: the CA, the credentials, a presented token
    let cfg = match client_config(&c.ca) {
        Ok(cfg) => cfg,
        Err(e) => return usage(err, &e),
    };
    let creds = match load_credentials_from(&c.credentials, owned) {
        Ok(creds) => creds,
        Err(e) => return usage(err, &e),
    };
    let token = match c
        .op
        .token_file()
        .map(|p| load_lock_token_from(p, owned))
        .transpose()
    {
        Ok(t) => t,
        Err(e) => return usage(err, &e),
    };
    // the file a returned secret or token goes to is created before the request is sent, so neither an existing path
    // nor a failed create can lose a credential or a lock the server has already made
    let reserved = match (&c.op, c.op.token_out()) {
        (AdminOp::PrincipalCreate { secret_out }, _) => match reserve("--secret-out", secret_out) {
            Ok(r) => Some(r),
            Err(e) => return usage(err, &e),
        },
        (_, Some(p)) => match reserve("--lock-token-out", p) {
            Ok(r) => Some(r),
            Err(e) => return usage(err, &e),
        },
        _ => None,
    };
    let body = body_of(&c.op);
    // SigV4's `x-amz-date` is the client's own wall clock by definition (the server bounds the skew); it decides
    // nothing here, so it is not SEAM-06 trusted time (as `grant`)
    #[allow(clippy::disallowed_methods)]
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let req = request(c, &creds, &amz_date(now), &body, token.as_ref());
    drop(creds);
    drop(token);
    let mut answer = match exchange(&c.host, c.port, &c.sni, cfg, &req) {
        Ok(a) => a,
        Err(f) => {
            let what = if f.sent {
                "no response"
            } else {
                "no verified connection"
            };
            let _ = writeln!(
                err,
                "nv-stxctl: {label}: {}:{}: {what}: {}",
                c.host, c.port, f.msg
            );
            return transport_exit(&f, c.op.mutation());
        }
    };
    drop(req);
    let outcome = classify(&c.op, &answer);
    // the answer's body may hold the new secret or a token: wiped once classified
    zeroize::Zeroize::zeroize(&mut answer.body);
    let outcome = match outcome {
        Ok(o) => o,
        Err((code, line)) => {
            let _ = writeln!(err, "nv-stxctl: {label}: {line}");
            return code;
        }
    };
    let saved = reserved.as_ref().map(|r| r.path().to_owned());
    if let Some(r) = reserved {
        let written = match &outcome {
            Outcome::Created(cr) => {
                let text = Zeroizing::new(format!(
                    "access_key_id={}\nsecret_access_key={}",
                    cr.access_key_id,
                    cr.secret.as_str()
                ));
                r.write(text.as_bytes()).map_err(|e| {
                    format!(
                        "{e}: principal {} was created but its secret was not saved; it cannot be shown again",
                        cr.principal
                    )
                })
            }
            Outcome::Lock(Lock { token: Some(t), .. }) => r.write(t.expose().as_bytes()).map_err(|e| {
                format!(
                    "{e}: the lock is held but its token was not saved; it lapses unless heartbeated, or break it"
                )
            }),
            // unreachable by classify's forms: a reserved file is only for an outcome that carries its value
            _ => Err("the answer carries no value to save".to_owned()),
        };
        if let Err(e) = written {
            let _ = writeln!(err, "nv-stxctl: {label}: {e}");
            return EXIT_INTERNAL;
        }
    }
    print(&outcome, c.json, saved.as_deref(), out);
    0
}

/// `main`'s entry: parse, then run; `helper` is the default profile's `ssm_helper` (S2.19 slice 2).
pub(crate) fn cli(
    argv: &[&str],
    helper: Option<&Path>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    match parse_argv_with(argv, helper) {
        Ok(c) => run(&c, &crate::remote::process_owns, out, err),
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}\n{USAGE}");
            EXIT_USAGE
        }
    }
}
