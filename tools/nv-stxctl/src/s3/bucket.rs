//! `nv-stxctl s3 bucket …` (S2.19 plan slice 4, S3 admin part A): a namespace's buckets and their configuration over
//! S3, the operations nv-stx-lb serves on its S3 listener (`SERVED`) and CP-021 parses, not the management API. These
//! are not the cluster authority's `bucket list|show` (a broker read of the bucket records).
//!
//! | Verb | Request | Body | Prints |
//! |---|---|---|---|
//! | `list` | `GET /` | none | one line per bucket: name, creation time, region |
//! | `create <b> [--object-lock]` | `PUT /b` (`x-amz-bucket-object-lock-enabled: true`) | none | the `Location` |
//! | `delete <b>` | `DELETE /b` | none | nothing on `204` |
//! | `policy get <b>` | `GET /b?policy` | none | the policy document as received |
//! | `policy put <b> --file F` | `PUT /b?policy` | F's bytes (JSON) | nothing on `204` |
//! | `policy delete <b>` | `DELETE /b?policy` | none | nothing on `204` |
//! | `versioning get <b>` | `GET /b?versioning` | none | `Enabled`, `Suspended` or `Unversioned` |
//! | `versioning put <b> --status S` | `PUT /b?versioning` | a `VersioningConfiguration` (XML) | nothing on `200` |
//! | `object-lock get <b>` | `GET /b?object-lock` | none | `Enabled` and the default retention, if any |
//! | `object-lock put <b> [--mode M --days N\|--years N]` | `PUT /b?object-lock` | an `ObjectLockConfiguration` (XML) | nothing on `200` |
//! | `limits get <b>` | `GET /b?x-nv-stx-limits` | none | the document's generation and the limits view |
//! | `limits put <b> --file F --if-match G` | `PUT /b?x-nv-stx-limits`, `If-Match: "lim-G"` | F's bytes (JSON) | the new generation |
//! | `limits apply <b> --file F [--dry-run]` | `GET`, then at most one `PUT /b?x-nv-stx-limits` | F's bytes (JSON) | a declarative result |
//!
//! `limits apply` (S2.19 plan slice 13, plan §2 rule 9; [`limits_apply`]) is the declarative form, on
//! `crate::remote::declarative`'s pieces. The file is the change `limits put` sends (`{"set": [...], "unset": [...]}`,
//! nv-stx-admission's request form), so "equal" means the change would leave the bucket's configured terms as they are:
//! the view's `source: "bucket"` entries, by dimension, are the stored document; the file's change applied to them is the
//! wanted one, and the two are compared as canonical JSON (each term has one spelling, SEAM-21 INV-ADM-16). Equal:
//! `{"changed":false,"generation":"<g>"}`, exit 0, and no `PUT` is sent. Otherwise one signed `PUT` of the file's exact
//! bytes with `If-Match: "lim-<generation read>"`; a stale generation is CP-021's 412, exit 6. A change this reading
//! cannot apply (an unknown member, a dimension twice, an empty change) is never called equal: it is sent, and CP-021
//! judges it. `--dry-run` sends nothing after the read: CP-021 has no limits validate operation (only
//! GetBucketLimits and PutBucketLimits classify), so the result is the RFC 6902 patch between the configured terms
//! with `"validated_by":"none"`. CP-021 reads no `Idempotency-Key`, so this verb sends none and takes no
//! `--idempotency-key`: the `If-Match` generation is what makes a re-run safe.
//!
//! Every verb also takes `--endpoint HOST:PORT --sni NAME --ca CA.pem --credentials FILE [--output json]`, with
//! `grant`'s transport, TLS, credentials-file and signing rules ([`super`]): the secret is read only from the 0600 file,
//! never argv or the environment, and nothing signed is printed. A query subresource is sent as `name=` (SigV4's
//! canonical form of `?name`, which CP-021's `op::classify` takes as the flag with an empty value).
//!
//! - The bucket is one positional argument, a SEAM-02 `BucketName` (nv-stx-types `name::BucketName`, the rule the
//!   existing `--bucket` options use and the metadata broker enforces; every name it accepts, CP-021's SEAM-07 §3.9.1
//!   `bucket_name` accepts too). It is checked before any connection (exit 2), as are every option and file.
//! - File bodies are the file's exact bytes, from a regular file of 1 byte up to CP-021's bound for the operation
//!   ([`POLICY_MAX`]: CP-021 `bucket::POLICY_BODY_MAX`, SEAM-14 §3.13's 20 KiB; [`LIMITS_MAX`]: CP-021
//!   `bucket::LIMITS_BODY_MAX`, nv-stx-admission's 4 KiB), read at most one byte past it, so a larger file is refused
//!   without being read whole and nothing is sent.
//! - The versioning and Object Lock bodies are built from typed options, in the form CP-021's `parse_versioning` and
//!   `parse_object_lock_configuration` read (the Object Lock configuration is one fixed `Enabled` and an optional
//!   default retention, so `--mode` with exactly one of `--days` 1..=36,500 or `--years` 1..=100 states all of it, and
//!   none of the three states a configuration with no default retention). This is the smaller faithful form than a
//!   configuration file.
//! - A limits write is conditional by construction (CP-021 `put_bucket_limits_args`): `--if-match` names the generation
//!   of the ETag `limits get` printed (`"lim-<generation>"`, 0 for a bucket with no document), signed with the request.
//! - None of these operations takes an `Idempotency-Key` (CP-021 reads none), so no verb has `--idempotency-key`.
//! - An answer outside its form is never printed: it is refused (a create's or a put's: exit 12, the change may have
//!   been made; a read's: exit 1). Any other answer is `grant`'s one stderr line (status, S3 `<Code>`,
//!   `x-nv-stx-error-code`) and exit code; a create is not idempotent (a second answers 409), so its 5xx with no
//!   registered code exits 12 like `grant create`'s. No answer after a create, put or delete was sent is 12
//!   (`outcome_unknown`); after a read, 13.

use std::io::{Read as _, Write};
use std::path::{Path, PathBuf};

use nv_stx_errors::map::cli::exit_code;
use nv_stx_errors::{Effect, ErrorKind};
use nv_stx_types::id::PrincipalId;
use nv_stx_types::name::BucketName;
use rustls::pki_types::ServerName;

use super::{
    Answer, Credentials, REGION, SERVICE, ToSign, USER_AGENT, amz_date, canonical_query,
    client_config, endpoint, exchange_capped, load_credentials_from, refused_exit, s3_code,
    sha256_hex, sign_v4, uri_encode,
};
use crate::remote::{EXIT_INTERNAL, EXIT_USAGE, OwnerCheck, transport_exit};
use crate::secrets::SecretSource;

/// The usage lines.
pub(crate) const USAGE: &str = "usage: nv-stxctl s3 bucket list <connection>\n       \
     nv-stxctl s3 bucket create <bucket> [--object-lock] <connection>\n       \
     nv-stxctl s3 bucket delete <bucket> <connection>\n       \
     nv-stxctl s3 bucket policy get <bucket> <connection>\n       \
     nv-stxctl s3 bucket policy put <bucket> --file <policy.json> <connection>\n       \
     nv-stxctl s3 bucket policy delete <bucket> <connection>\n       \
     nv-stxctl s3 bucket versioning get <bucket> <connection>\n       \
     nv-stxctl s3 bucket versioning put <bucket> --status <Enabled|Suspended> <connection>\n       \
     nv-stxctl s3 bucket object-lock get <bucket> <connection>\n       \
     nv-stxctl s3 bucket object-lock put <bucket> [--mode <GOVERNANCE|COMPLIANCE> --days <1..36500> | --years <1..100>] <connection>\n       \
     nv-stxctl s3 bucket limits get <bucket> <connection>\n       \
     nv-stxctl s3 bucket limits put <bucket> --file <limits.json> --if-match <generation> <connection>\n       \
     nv-stxctl s3 bucket limits apply <bucket> --file <limits.json> [--dry-run] <connection>   (reads first, writes only a \
     change under If-Match = the generation read; --dry-run: the RFC 6902 diff, no write, validated_by none; no \
     Idempotency-Key: CP-021 reads none)\n       \
     <connection>: --endpoint <host>:<port> --sni <name> --ca <ca.pem> --credentials <file> [--output json]\n       \
     (a policy file holds 1 to 20480 bytes, a limits file 1 to 4096; --credentials: a 0600 file of access_key_id= and \
     secret_access_key= lines; --credentials-ssm <parameter> for --credentials: the same lines through \
     the default profile's ssm_helper on the operator host)";

/// The largest bucket policy CP-021 accepts (`bucket::POLICY_BODY_MAX`, SEAM-14 §3.13: 20 KiB).
pub(crate) const POLICY_MAX: usize = 20 * 1024;
/// The largest bucket-limits change CP-021 accepts (`bucket::LIMITS_BODY_MAX`, nv-stx-admission's 4 KiB).
pub(crate) const LIMITS_MAX: usize = 4 * 1024;
/// The longest default retention in days CP-021 accepts (`bucket::DEFAULT_RETENTION_DAYS_MAX`).
pub(crate) const DAYS_MAX: u32 = 36_500;
/// The longest default retention in years CP-021 accepts (`bucket::DEFAULT_RETENTION_YEARS_MAX`).
pub(crate) const YEARS_MAX: u32 = 100;
/// A ListBuckets answer's byte cap: CP-019 answers at most 256 buckets (nv-stx-metadata `LIST_BUCKETS_MAX`), each
/// entry at most ~340 bytes with an escaped 32-byte region, past [`super::exchange`]'s 64 KiB.
const LIST_RESPONSE_MAX: usize = 256 << 10;
/// Every other answer's cap ([`super::exchange`]'s).
const RESPONSE_MAX: usize = 64 << 10;

const S3_XMLNS: &str = "http://s3.amazonaws.com/doc/2006-03-01/";
const XML_DECL: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>";
const JSON: &str = "application/json";
const XML: &str = "application/xml";
const LOCK_ENABLED: &str = "x-amz-bucket-object-lock-enabled";

/// A bucket's versioning state, as `versioning put` sets it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Versioning {
    Enabled,
    Suspended,
}

impl Versioning {
    fn text(self) -> &'static str {
        match self {
            Self::Enabled => "Enabled",
            Self::Suspended => "Suspended",
        }
    }
}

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

/// A default retention period.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Period {
    Days(u32),
    Years(u32),
}

/// A bucket's default retention: the mode and the period.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Retention {
    pub(crate) mode: Mode,
    pub(crate) period: Period,
}

/// What `s3 bucket` does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BucketOp {
    /// ListBuckets.
    List,
    /// CreateBucket, lock-enabled with `--object-lock`.
    Create { object_lock: bool },
    /// DeleteBucket.
    Delete,
    /// GetBucketPolicy.
    PolicyGet,
    /// PutBucketPolicy: the document file (read before the connection).
    PolicyPut { file: PathBuf },
    /// DeleteBucketPolicy.
    PolicyDelete,
    /// GetBucketVersioning.
    VersioningGet,
    /// PutBucketVersioning.
    VersioningPut { status: Versioning },
    /// GetObjectLockConfiguration.
    ObjectLockGet,
    /// PutObjectLockConfiguration: Object Lock `Enabled` and the default retention, if any.
    ObjectLockPut { retention: Option<Retention> },
    /// GetBucketLimits.
    LimitsGet,
    /// PutBucketLimits: the change file and the generation `If-Match` names.
    LimitsPut { file: PathBuf, if_match: u64 },
    /// (S2.19 slice 13) GetBucketLimits, then PutBucketLimits only for a change, under the generation read
    /// ([`limits_apply`]); `dry_run` sends no `PUT`.
    LimitsApply { file: PathBuf, dry_run: bool },
}

impl BucketOp {
    /// The verb's words after `s3`, for messages.
    fn label(&self) -> &'static str {
        match self {
            Self::List => "bucket list",
            Self::Create { .. } => "bucket create",
            Self::Delete => "bucket delete",
            Self::PolicyGet => "bucket policy get",
            Self::PolicyPut { .. } => "bucket policy put",
            Self::PolicyDelete => "bucket policy delete",
            Self::VersioningGet => "bucket versioning get",
            Self::VersioningPut { .. } => "bucket versioning put",
            Self::ObjectLockGet => "bucket object-lock get",
            Self::ObjectLockPut { .. } => "bucket object-lock put",
            Self::LimitsGet => "bucket limits get",
            Self::LimitsPut { .. } => "bucket limits put",
            Self::LimitsApply { .. } => "bucket limits apply",
        }
    }

    /// Whether the operation changes state (a lost answer is then `outcome_unknown`).
    fn mutation(&self) -> bool {
        !matches!(
            self,
            Self::List
                | Self::PolicyGet
                | Self::VersioningGet
                | Self::ObjectLockGet
                | Self::LimitsGet
                | Self::LimitsApply { dry_run: true, .. }
        )
    }

    /// Whether the operation writes (a create or a put: an answer outside its form may mean it was made).
    fn write(&self) -> bool {
        matches!(
            self,
            Self::Create { .. }
                | Self::PolicyPut { .. }
                | Self::VersioningPut { .. }
                | Self::ObjectLockPut { .. }
                | Self::LimitsPut { .. }
        )
    }
}

/// A parsed `s3 bucket` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BucketCall {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) sni: String,
    pub(crate) ca: PathBuf,
    /// `--credentials <file>` or `--credentials-ssm <name>` (S2.19 slice 2).
    pub(crate) credentials: SecretSource,
    /// The bucket; `None` for `list` only.
    pub(crate) bucket: Option<String>,
    pub(crate) op: BucketOp,
    pub(crate) json: bool,
}

/// Whether `argv` is an `s3 bucket` verb.
pub(crate) fn is_s3_bucket(argv: &[&str]) -> bool {
    matches!(argv, ["s3", "bucket", ..])
}

/// The verbs, before their options are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verb {
    List,
    Create,
    Delete,
    PolicyGet,
    PolicyPut,
    PolicyDelete,
    VersioningGet,
    VersioningPut,
    ObjectLockGet,
    ObjectLockPut,
    LimitsGet,
    LimitsPut,
    LimitsApply,
}

impl Verb {
    fn label(self) -> &'static str {
        match self {
            Self::List => "bucket list",
            Self::Create => "bucket create",
            Self::Delete => "bucket delete",
            Self::PolicyGet => "bucket policy get",
            Self::PolicyPut => "bucket policy put",
            Self::PolicyDelete => "bucket policy delete",
            Self::VersioningGet => "bucket versioning get",
            Self::VersioningPut => "bucket versioning put",
            Self::ObjectLockGet => "bucket object-lock get",
            Self::ObjectLockPut => "bucket object-lock put",
            Self::LimitsGet => "bucket limits get",
            Self::LimitsPut => "bucket limits put",
            Self::LimitsApply => "bucket limits apply",
        }
    }

    /// The options this verb owns, each taking a value.
    fn own(self) -> &'static [&'static str] {
        match self {
            Self::PolicyPut => &["--file"],
            Self::VersioningPut => &["--status"],
            Self::ObjectLockPut => &["--mode", "--days", "--years"],
            Self::LimitsPut => &["--file", "--if-match"],
            Self::LimitsApply => &["--file"],
            _ => &[],
        }
    }

    /// The switches this verb owns (no value).
    fn switches(self) -> &'static [&'static str] {
        match self {
            Self::Create => &["--object-lock"],
            Self::LimitsApply => &["--dry-run"],
            _ => &[],
        }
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

/// A canonical decimal (no sign, no leading zero but `0` itself) that fits a `u64`.
fn canonical_u64(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse::<u64>().ok()
}

/// A count of 1..=`max`, canonical.
fn count(s: &str, max: u32) -> Option<u32> {
    canonical_u64(s)
        .and_then(|n| u32::try_from(n).ok())
        .filter(|n| (1..=max).contains(n))
}

/// [`parse_argv_with`] with no SSM helper.
///
/// # Errors
/// A usage message; nothing is read or sent.
#[cfg(test)]
pub(crate) fn parse_argv(argv: &[&str]) -> Result<BucketCall, String> {
    parse_argv_with(argv, None)
}

/// Parses `s3 bucket …`. No file is read: [`run`] reads a body file before any connection.
///
/// # Errors
/// A usage message; nothing is read or sent.
pub(crate) fn parse_argv_with(argv: &[&str], helper: Option<&Path>) -> Result<BucketCall, String> {
    let (verb, rest) = match argv {
        ["s3", "bucket", "list", rest @ ..] => (Verb::List, rest),
        ["s3", "bucket", "create", rest @ ..] => (Verb::Create, rest),
        ["s3", "bucket", "delete", rest @ ..] => (Verb::Delete, rest),
        ["s3", "bucket", "policy", "get", rest @ ..] => (Verb::PolicyGet, rest),
        ["s3", "bucket", "policy", "put", rest @ ..] => (Verb::PolicyPut, rest),
        ["s3", "bucket", "policy", "delete", rest @ ..] => (Verb::PolicyDelete, rest),
        ["s3", "bucket", "versioning", "get", rest @ ..] => (Verb::VersioningGet, rest),
        ["s3", "bucket", "versioning", "put", rest @ ..] => (Verb::VersioningPut, rest),
        ["s3", "bucket", "object-lock", "get", rest @ ..] => (Verb::ObjectLockGet, rest),
        ["s3", "bucket", "object-lock", "put", rest @ ..] => (Verb::ObjectLockPut, rest),
        ["s3", "bucket", "limits", "get", rest @ ..] => (Verb::LimitsGet, rest),
        ["s3", "bucket", "limits", "put", rest @ ..] => (Verb::LimitsPut, rest),
        ["s3", "bucket", "limits", "apply", rest @ ..] => (Verb::LimitsApply, rest),
        _ => {
            return Err(
                "s3 bucket takes list, create, delete, policy get|put|delete, versioning get|put, \
                 object-lock get|put or limits get|put|apply"
                    .to_owned(),
            );
        }
    };
    let label = verb.label();
    let mut flags: Vec<(&str, Option<&str>)> = Vec::new();
    let mut bucket: Option<&str> = None;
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
        } else if verb == Verb::List {
            return Err(format!("{label}: takes no bucket name"));
        } else if bucket.is_some() {
            return Err(format!("{label}: takes one bucket name"));
        } else {
            bucket = Some(tok);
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
    let bucket = match (verb, bucket) {
        (Verb::List, _) => None,
        (_, None) => return Err(format!("{label}: the bucket name is required")),
        (_, Some(b)) => {
            // the name is customer data: the message never echoes it (SEAM-02 INV-DM-34)
            BucketName::new(b)
                .map_err(|_| format!("{label}: the bucket name is not a valid bucket name"))?;
            Some(b.to_owned())
        }
    };
    let op = match verb {
        Verb::List => BucketOp::List,
        Verb::Create => BucketOp::Create {
            object_lock: has("--object-lock"),
        },
        Verb::Delete => BucketOp::Delete,
        Verb::PolicyGet => BucketOp::PolicyGet,
        Verb::PolicyPut => BucketOp::PolicyPut {
            file: PathBuf::from(get("--file")?),
        },
        Verb::PolicyDelete => BucketOp::PolicyDelete,
        Verb::VersioningGet => BucketOp::VersioningGet,
        Verb::VersioningPut => BucketOp::VersioningPut {
            status: match get("--status")? {
                "Enabled" => Versioning::Enabled,
                "Suspended" => Versioning::Suspended,
                _ => return Err(format!("{label}: --status must be Enabled or Suspended")),
            },
        },
        Verb::ObjectLockGet => BucketOp::ObjectLockGet,
        Verb::ObjectLockPut => {
            let mode = match find("--mode") {
                None => None,
                Some("GOVERNANCE") => Some(Mode::Governance),
                Some("COMPLIANCE") => Some(Mode::Compliance),
                Some(_) => {
                    return Err(format!("{label}: --mode must be GOVERNANCE or COMPLIANCE"));
                }
            };
            let days = find("--days")
                .map(|d| {
                    count(d, DAYS_MAX)
                        .ok_or_else(|| format!("{label}: --days must be 1 to {DAYS_MAX}"))
                })
                .transpose()?;
            let years = find("--years")
                .map(|y| {
                    count(y, YEARS_MAX)
                        .ok_or_else(|| format!("{label}: --years must be 1 to {YEARS_MAX}"))
                })
                .transpose()?;
            let retention = match (mode, days, years) {
                (None, None, None) => None,
                (Some(mode), Some(d), None) => Some(Retention {
                    mode,
                    period: Period::Days(d),
                }),
                (Some(mode), None, Some(y)) => Some(Retention {
                    mode,
                    period: Period::Years(y),
                }),
                _ => {
                    return Err(format!(
                        "{label}: a default retention is --mode with exactly one of --days or --years"
                    ));
                }
            };
            BucketOp::ObjectLockPut { retention }
        }
        Verb::LimitsGet => BucketOp::LimitsGet,
        Verb::LimitsPut => BucketOp::LimitsPut {
            file: PathBuf::from(get("--file")?),
            if_match: canonical_u64(get("--if-match")?).ok_or_else(|| {
                format!(
                    "{label}: --if-match must be a generation (a decimal, 0 for no document yet)"
                )
            })?,
        },
        Verb::LimitsApply => BucketOp::LimitsApply {
            file: PathBuf::from(get("--file")?),
            dry_run: has("--dry-run"),
        },
    };
    let json = match find("--output") {
        None | Some("table") => false,
        Some("json") => true,
        Some(_) => return Err(format!("{label}: --output must be table or json")),
    };
    Ok(BucketCall {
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
        bucket,
        op,
        json,
    })
}

/// A body file's bytes: a regular file of 1 to `max` bytes, read at most one byte past the bound, so a larger file is
/// refused without being read whole.
///
/// # Errors
/// A usage message naming the file (never its bytes).
pub(crate) fn read_body_file(path: &Path, max: usize) -> Result<Vec<u8>, String> {
    let shown = path.display();
    let f = std::fs::File::open(path).map_err(|e| format!("cannot read {shown}: {e}"))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("cannot read {shown}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{shown} is not a regular file"));
    }
    let mut bytes = Vec::new();
    let bound = u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1);
    f.take(bound)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read {shown}: {e}"))?;
    if bytes.is_empty() || bytes.len() > max {
        return Err(format!("{shown} must hold 1 to {max} bytes"));
    }
    Ok(bytes)
}

/// The `VersioningConfiguration` for `status`.
pub(crate) fn versioning_body(status: Versioning) -> Vec<u8> {
    format!(
        "{XML_DECL}<VersioningConfiguration xmlns=\"{S3_XMLNS}\"><Status>{}</Status></VersioningConfiguration>",
        status.text()
    )
    .into_bytes()
}

/// The `ObjectLockConfiguration` for `retention` (CP-021's `render_object_lock_configuration` form).
pub(crate) fn object_lock_body(retention: Option<Retention>) -> Vec<u8> {
    let mut b = format!(
        "{XML_DECL}<ObjectLockConfiguration xmlns=\"{S3_XMLNS}\"><ObjectLockEnabled>Enabled</ObjectLockEnabled>"
    );
    if let Some(r) = retention {
        let (name, n) = match r.period {
            Period::Days(n) => ("Days", n),
            Period::Years(n) => ("Years", n),
        };
        b.push_str(&format!(
            "<Rule><DefaultRetention><Mode>{}</Mode><{name}>{n}</{name}></DefaultRetention></Rule>",
            r.mode.text()
        ));
    }
    b.push_str("</ObjectLockConfiguration>");
    b.into_bytes()
}

/// The request body of `op`: a put's file bytes or its built document; empty otherwise.
///
/// # Errors
/// A usage message naming an unreadable or out-of-bounds file.
pub(crate) fn body_of(op: &BucketOp) -> Result<Vec<u8>, String> {
    Ok(match op {
        BucketOp::PolicyPut { file } => read_body_file(file, POLICY_MAX)?,
        BucketOp::LimitsPut { file, .. } | BucketOp::LimitsApply { file, .. } => {
            read_body_file(file, LIMITS_MAX)?
        }
        BucketOp::VersioningPut { status } => versioning_body(*status),
        BucketOp::ObjectLockPut { retention } => object_lock_body(*retention),
        _ => Vec::new(),
    })
}

/// The method, the query subresource (sent as `name=`) and the body's content type of `op`.
fn shape(op: &BucketOp) -> (&'static str, Option<&'static str>, &'static str) {
    match op {
        BucketOp::List | BucketOp::Create { .. } | BucketOp::Delete => {
            let m = match op {
                BucketOp::List => "GET",
                BucketOp::Create { .. } => "PUT",
                _ => "DELETE",
            };
            (m, None, XML)
        }
        BucketOp::PolicyGet => ("GET", Some("policy"), JSON),
        BucketOp::PolicyPut { .. } => ("PUT", Some("policy"), JSON),
        BucketOp::PolicyDelete => ("DELETE", Some("policy"), JSON),
        BucketOp::VersioningGet => ("GET", Some("versioning"), XML),
        BucketOp::VersioningPut { .. } => ("PUT", Some("versioning"), XML),
        BucketOp::ObjectLockGet => ("GET", Some("object-lock"), XML),
        BucketOp::ObjectLockPut { .. } => ("PUT", Some("object-lock"), XML),
        // `limits apply` sends its GET and PUT as `LimitsGet` and `LimitsPut` calls ([`limits_apply`])
        BucketOp::LimitsGet | BucketOp::LimitsApply { .. } => {
            ("GET", Some("x-nv-stx-limits"), JSON)
        }
        BucketOp::LimitsPut { .. } => ("PUT", Some("x-nv-stx-limits"), JSON),
    }
}

/// The request for `c` at `amz_date`, signed with `creds` (`grant`'s shape: path-style, the signed headers `host`,
/// `x-amz-content-sha256` and `x-amz-date`, plus a create's lock flag and a limits put's `If-Match`), with `body`
/// after the head. It holds the `Authorization` header: never print it.
pub(crate) fn request(c: &BucketCall, creds: &Credentials, amz_date: &str, body: &[u8]) -> Vec<u8> {
    let (method, sub, content_type) = shape(&c.op);
    let query: Vec<(&str, &str)> = sub.map(|s| (s, "")).into_iter().collect();
    let path = c
        .bucket
        .as_deref()
        .map_or_else(|| "/".to_owned(), |b| format!("/{b}"));
    let host = format!("{}:{}", c.sni, c.port);
    let payload = sha256_hex(body);
    // extra signed headers: (wire name, signed name, value)
    let mut extra: Vec<(&str, &str, String)> = Vec::new();
    match &c.op {
        BucketOp::Create { object_lock: true } => {
            extra.push((LOCK_ENABLED, LOCK_ENABLED, "true".to_owned()));
        }
        BucketOp::LimitsPut { if_match, .. } => {
            extra.push(("If-Match", "if-match", format!("\"lim-{if_match}\"")));
        }
        _ => {}
    }
    let mut signed: Vec<(&str, &str)> = vec![
        ("host", &host),
        ("x-amz-content-sha256", &payload),
        ("x-amz-date", amz_date),
    ];
    signed.extend(extra.iter().map(|(_, n, v)| (*n, v.as_str())));
    let auth = sign_v4(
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
    );
    let target = if query.is_empty() {
        uri_encode(&path, true)
    } else {
        format!("{}?{}", uri_encode(&path, true), canonical_query(&query))
    };
    let extra_lines: String = extra
        .iter()
        .map(|(n, _, v)| format!("{n}: {v}\r\n"))
        .collect();
    let content_type = if body.is_empty() {
        String::new()
    } else {
        format!("Content-Type: {content_type}\r\n")
    };
    let mut out = format!(
        "{method} {target} HTTP/1.1\r\nHost: {host}\r\nx-amz-date: {amz_date}\r\nx-amz-content-sha256: {payload}\r\n\
         {extra_lines}Authorization: {auth}\r\n{content_type}Content-Length: {}\r\nUser-Agent: {USER_AGENT}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

/// One bucket of a listing, each value checked against its form.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct Entry {
    pub(crate) name: String,
    pub(crate) creation_date: String,
    pub(crate) region: String,
}

/// What an answer means.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// ListBuckets: the owner the document names, if any, and the buckets.
    Listed {
        owner: Option<String>,
        buckets: Vec<Entry>,
    },
    /// CreateBucket: the `Location`.
    Created { location: String },
    /// A delete or a put with nothing to print.
    Done,
    /// GetBucketPolicy: the JSON document, as received.
    Policy(Vec<u8>),
    /// GetBucketVersioning: `None` for a bucket never versioned.
    Versioning(Option<Versioning>),
    /// GetObjectLockConfiguration: Object Lock is `Enabled`; the default retention, if any.
    ObjectLock(Option<Retention>),
    /// GetBucketLimits: the document's generation and the JSON view, as received.
    Limits { generation: u64, document: Vec<u8> },
    /// PutBucketLimits: the new generation.
    LimitsWritten { generation: u64 },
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

/// XML character data with CP-021's five escapes (`adapter::xml_text`) undone; `None` for any other markup.
fn unescape(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(at) = rest.find(['&', '<', '>']) {
        out.push_str(rest.get(..at)?);
        let tail = rest.get(at..)?;
        let (c, n) = [
            ("&amp;", '&'),
            ("&lt;", '<'),
            ("&gt;", '>'),
            ("&quot;", '"'),
            ("&apos;", '\''),
        ]
        .iter()
        .find(|(e, _)| tail.starts_with(e))
        .map(|(e, c)| (*c, e.len()))?;
        out.push(c);
        rest = tail.get(n..)?;
    }
    out.push_str(rest);
    Some(out)
}

/// An ISO 8601 UTC time as CP-021 renders it (`YYYY-MM-DDTHH:MM:SS.mmmZ`): its characters only.
fn is_time(s: &str) -> bool {
    s.len() == 24
        && s.bytes().enumerate().all(|(i, b)| match i {
            4 | 7 => b == b'-',
            10 => b == b'T',
            13 | 16 => b == b':',
            19 => b == b'.',
            23 => b == b'Z',
            _ => b.is_ascii_digit(),
        })
}

/// A SEAM-07 §3.5 signing region: 1 to 32 bytes of visible ASCII, no `/`.
fn is_region(s: &str) -> bool {
    (1..=32).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_graphic() && b != b'/')
}

/// A `ListAllMyBucketsResult` document.
fn listing(body: &str) -> Option<Outcome> {
    let inner = root(body, "ListAllMyBucketsResult")?;
    let (owner, r) = match element(inner, "Owner") {
        Some((o, r)) => {
            let (id, after) = element(o, "ID")?;
            let id = unescape(id).filter(|_| after.is_empty())?;
            PrincipalId::parse_text(&id).ok()?;
            (Some(id), r)
        }
        None => (None, inner),
    };
    let (mut list, after) = element(r, "Buckets")?;
    if !after.is_empty() {
        return None;
    }
    let mut buckets = Vec::new();
    while !list.is_empty() {
        let (e, rest) = element(list, "Bucket")?;
        let (name, x) = element(e, "Name")?;
        let (date, x) = element(x, "CreationDate")?;
        let (region, x) = element(x, "BucketRegion")?;
        let region = unescape(region)?;
        let ok =
            x.is_empty() && BucketName::new(name).is_ok() && is_time(date) && is_region(&region);
        if !ok {
            return None;
        }
        buckets.push(Entry {
            name: name.to_owned(),
            creation_date: date.to_owned(),
            region,
        });
        list = rest;
    }
    Some(Outcome::Listed { owner, buckets })
}

/// A `VersioningConfiguration` document: no `Status` for a bucket never versioned.
fn versioning(body: &str) -> Option<Outcome> {
    let state = match root(body, "VersioningConfiguration")? {
        "" => None,
        "<Status>Enabled</Status>" => Some(Versioning::Enabled),
        "<Status>Suspended</Status>" => Some(Versioning::Suspended),
        _ => return None,
    };
    Some(Outcome::Versioning(state))
}

/// An `ObjectLockConfiguration` document in CP-021's rendered form.
fn object_lock(body: &str) -> Option<Outcome> {
    let inner = root(body, "ObjectLockConfiguration")?;
    let (enabled, r) = element(inner, "ObjectLockEnabled")?;
    if enabled != "Enabled" {
        return None;
    }
    if r.is_empty() {
        return Some(Outcome::ObjectLock(None));
    }
    let (rule, after) = element(r, "Rule")?;
    let (dr, rule_after) = element(rule, "DefaultRetention")?;
    if !after.is_empty() || !rule_after.is_empty() {
        return None;
    }
    let (mode, x) = element(dr, "Mode")?;
    let mode = match mode {
        "GOVERNANCE" => Mode::Governance,
        "COMPLIANCE" => Mode::Compliance,
        _ => return None,
    };
    let (period, x) = match (element(x, "Days"), element(x, "Years")) {
        (Some((d, x)), None) => (Period::Days(count(d, DAYS_MAX)?), x),
        (None, Some((y, x))) => (Period::Years(count(y, YEARS_MAX)?), x),
        _ => return None,
    };
    x.is_empty()
        .then_some(Outcome::ObjectLock(Some(Retention { mode, period })))
}

/// A JSON body of 1 to `max` bytes with `content-type: application/json`, as received.
fn json_body(a: &Answer, max: usize) -> Option<Vec<u8>> {
    let ok = a.one_header("content-type") == Some(JSON)
        && (1..=max).contains(&a.body.len())
        && serde_json::from_slice::<serde_json::Value>(&a.body).is_ok_and(|v| v.is_object());
    ok.then(|| a.body.clone())
}

/// The generation of the answer's one ETag, `"lim-<canonical decimal>"`.
fn limits_generation(a: &Answer) -> Option<u64> {
    let tag = a.one_header("etag")?;
    canonical_u64(tag.strip_prefix("\"lim-")?.strip_suffix('"')?)
}

/// What an answer means for `c`, or `Err((exit, line))` with one stderr line naming the status and the well-formed
/// codes only (`grant`'s rules).
pub(crate) fn classify(c: &BucketCall, a: &Answer) -> Result<Outcome, (u8, String)> {
    // SEAM-20 INV-ERR-14: a create or put answered outside its form may have been made (effect unknown)
    let unknown = || exit_code(ErrorKind::Internal, Effect::Unknown).unwrap_or(EXIT_INTERNAL);
    let body = std::str::from_utf8(&a.body).ok();
    let read = |o: Option<Outcome>, what: &str| {
        o.ok_or_else(|| (EXIT_INTERNAL, format!("HTTP 200 is not {what}")))
    };
    match (&c.op, a.status) {
        (BucketOp::List, 200) => read(body.and_then(listing), "a ListAllMyBucketsResult document"),
        (BucketOp::Create { .. }, 200) => {
            let want = c.bucket.as_deref().map(|b| format!("/{b}"));
            match a.one_header("location") {
                Some(l) if Some(l) == want.as_deref() => Ok(Outcome::Created {
                    location: l.to_owned(),
                }),
                _ => Err((
                    unknown(),
                    "HTTP 200 does not name the bucket's Location (the bucket may exist)"
                        .to_owned(),
                )),
            }
        }
        (BucketOp::Delete | BucketOp::PolicyPut { .. } | BucketOp::PolicyDelete, 204)
        | (BucketOp::VersioningPut { .. } | BucketOp::ObjectLockPut { .. }, 200) => {
            Ok(Outcome::Done)
        }
        (BucketOp::PolicyGet, 200) => read(
            json_body(a, POLICY_MAX).map(Outcome::Policy),
            "a bucket policy document",
        ),
        (BucketOp::VersioningGet, 200) => read(
            body.and_then(versioning),
            "a VersioningConfiguration document",
        ),
        (BucketOp::ObjectLockGet, 200) => read(
            body.and_then(object_lock),
            "an ObjectLockConfiguration document",
        ),
        (BucketOp::LimitsGet, 200) => read(
            limits_generation(a).and_then(|generation| {
                json_body(a, RESPONSE_MAX).map(|document| Outcome::Limits {
                    generation,
                    document,
                })
            }),
            "a limits view with its ETag",
        ),
        (BucketOp::LimitsPut { .. }, 200) => limits_generation(a)
            .map(|generation| Outcome::LimitsWritten { generation })
            .ok_or_else(|| {
                (
                    unknown(),
                    "HTTP 200 does not carry the limits ETag (the change may have been written)"
                        .to_owned(),
                )
            }),
        (op, s) if (200..300).contains(&s) && op.write() => Err((
            unknown(),
            format!("HTTP {s} is not the expected answer (the change may have been made)"),
        )),
        (_, s) if (200..300).contains(&s) => Err((
            EXIT_INTERNAL,
            format!("HTTP {s} is not the expected answer"),
        )),
        (op, s) => {
            let header = a.error_code.as_deref().filter(|c| {
                (1..=64).contains(&c.len())
                    && c.bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            });
            let mut line = format!("HTTP {s}");
            if let Some(code) = s3_code(&a.body) {
                line.push_str(&format!(", Code {code}"));
            }
            if let Some(code) = header {
                line.push_str(&format!(", x-nv-stx-error-code {code}"));
            }
            // SEAM-20 INV-ERR-14: (as `grant create`, review H1) a create is not idempotent (a second answers 409), and
            // a 5xx with no registered code cannot say whether it committed: 12, reconcile (list) before any retry
            let create_unknown = matches!(op, BucketOp::Create { .. })
                && (500..=599).contains(&s)
                && s != 501
                && header
                    .and_then(nv_stx_errors::registry::lookup_name)
                    .is_none()
                && s3_code(&a.body) != Some("SlowDown");
            let exit = if create_unknown {
                unknown()
            } else if s3_code(&a.body) == Some("SlowDown") && header.is_none() {
                exit_code(ErrorKind::Overloaded, Effect::None).unwrap_or(EXIT_INTERNAL)
            } else {
                refused_exit(s, header)
            };
            Err((exit, line))
        }
    }
}

fn retention_json(r: Option<Retention>) -> serde_json::Value {
    match r {
        None => serde_json::Value::Null,
        Some(Retention {
            mode,
            period: Period::Days(n),
        }) => serde_json::json!({ "mode": mode.text(), "days": n }),
        Some(Retention {
            mode,
            period: Period::Years(n),
        }) => serde_json::json!({ "mode": mode.text(), "years": n }),
    }
}

/// A JSON document as received, then a newline unless it ends with one.
fn raw_line(out: &mut impl Write, doc: &[u8]) {
    let _ = out.write_all(doc);
    if !doc.ends_with(b"\n") {
        let _ = out.write_all(b"\n");
    }
}

fn print(o: &Outcome, json: bool, out: &mut impl Write) {
    match o {
        Outcome::Listed { owner, buckets } if json => {
            let doc = serde_json::json!({ "owner": owner, "buckets": buckets });
            let _ = writeln!(out, "{doc}");
        }
        Outcome::Listed { buckets, .. } => {
            for b in buckets {
                let _ = writeln!(out, "{}\t{}\t{}", b.name, b.creation_date, b.region);
            }
        }
        Outcome::Created { location } if json => {
            let _ = writeln!(out, "{}", serde_json::json!({ "location": location }));
        }
        Outcome::Created { location } => {
            let _ = writeln!(out, "{location}");
        }
        Outcome::Done => {}
        Outcome::Policy(doc) => raw_line(out, doc),
        Outcome::Versioning(state) if json => {
            let doc = serde_json::json!({ "status": state.map(Versioning::text) });
            let _ = writeln!(out, "{doc}");
        }
        Outcome::Versioning(state) => {
            let _ = writeln!(out, "{}", state.map_or("Unversioned", Versioning::text));
        }
        Outcome::ObjectLock(r) if json => {
            let doc = serde_json::json!({
                "object_lock_enabled": true,
                "default_retention": retention_json(*r),
            });
            let _ = writeln!(out, "{doc}");
        }
        Outcome::ObjectLock(r) => {
            let text = match r {
                None => "Enabled".to_owned(),
                Some(Retention {
                    mode,
                    period: Period::Days(n),
                }) => format!("Enabled\t{}\t{n}\tdays", mode.text()),
                Some(Retention {
                    mode,
                    period: Period::Years(n),
                }) => format!("Enabled\t{}\t{n}\tyears", mode.text()),
            };
            let _ = writeln!(out, "{text}");
        }
        Outcome::Limits {
            generation,
            document,
        } if json => {
            // the view is spliced as received (validated JSON), never re-serialised
            let doc = String::from_utf8_lossy(document);
            let _ = writeln!(
                out,
                "{{\"generation\":{generation},\"limits\":{}}}",
                doc.trim()
            );
        }
        Outcome::Limits {
            generation,
            document,
        } => {
            let _ = writeln!(out, "{generation}");
            raw_line(out, document);
        }
        Outcome::LimitsWritten { generation } if json => {
            let _ = writeln!(out, "{}", serde_json::json!({ "generation": generation }));
        }
        Outcome::LimitsWritten { generation } => {
            let _ = writeln!(out, "{generation}");
        }
    }
}

/// The `x-amz-date` of a request signed now.
fn now_amz_date() -> String {
    // SigV4's `x-amz-date` is the client's own wall clock by definition (the server bounds the skew); it decides
    // nothing here, so it is not SEAM-06 trusted time (as `grant`)
    #[allow(clippy::disallowed_methods)]
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    amz_date(now)
}

/// The bucket's configured terms a GetBucketLimits view describes: `{<dimension>: <terms>}` for each entry whose
/// `source` is `"bucket"` (an entry at its registry default is not in the document); `None` for a view not of that form.
pub(crate) fn configured_terms(view: &serde_json::Value) -> Option<serde_json::Value> {
    let mut m = serde_json::Map::new();
    for d in view.get("dimensions")?.as_array()? {
        let name = d.get("dimension")?.as_str()?;
        match d.get("source")?.as_str()? {
            "bucket" => {
                m.insert(name.to_owned(), d.get("terms")?.clone());
            }
            "default" => {}
            _ => return None,
        }
    }
    Some(serde_json::Value::Object(m))
}

/// The configured terms after `change` (nv-stx-admission's request form: `unset` dimensions removed, then each `set`
/// entry's `ceiling`, `guaranteed` and `burst` stored under its `dimension`), or `None` when this reading cannot apply
/// it: an unknown member, an entry not of that form, a dimension named twice, or nothing to change (CP-021 refuses a
/// no-op). `None` is never equal: the change is sent and CP-021 judges it.
pub(crate) fn after_change(
    current: &serde_json::Value,
    change: &serde_json::Value,
) -> Option<serde_json::Value> {
    let o = change.as_object()?;
    if o.keys().any(|k| k != "set" && k != "unset") {
        return None;
    }
    let list = |k: &str| match o.get(k) {
        None => Some(Vec::new()),
        Some(v) => v.as_array().cloned(),
    };
    let (set, unset) = (list("set")?, list("unset")?);
    if set.is_empty() && unset.is_empty() {
        return None;
    }
    let mut m = current.as_object()?.clone();
    let mut seen = std::collections::BTreeSet::new();
    for n in &unset {
        let n = n.as_str()?;
        if !seen.insert(n.to_owned()) {
            return None;
        }
        m.remove(n);
    }
    for e in &set {
        let mut terms = e.as_object()?.clone();
        let name = terms.remove("dimension")?.as_str()?.to_owned();
        let keys: Vec<&str> = terms.keys().map(String::as_str).collect();
        if keys != ["burst", "ceiling", "guaranteed"] || !seen.insert(name.clone()) {
            return None;
        }
        m.insert(name, serde_json::Value::Object(terms));
    }
    Some(serde_json::Value::Object(m))
}

/// One signed request of `c` over a new verified connection; a failure is reported and its exit returned.
fn limits_exchange(
    c: &BucketCall,
    (cfg, creds): (&rustls::ClientConfig, &Credentials),
    body: &[u8],
    err: &mut impl Write,
) -> Result<Answer, u8> {
    let req = request(c, creds, &now_amz_date(), body);
    exchange_capped(&c.host, c.port, &c.sni, cfg.clone(), &req, RESPONSE_MAX).map_err(|f| {
        let what = if f.sent {
            "no response"
        } else {
            "no verified connection"
        };
        let _ = writeln!(
            err,
            "nv-stxctl: {}: {}:{}: {what}: {}",
            c.op.label(),
            c.host,
            c.port,
            f.msg
        );
        transport_exit(&f, c.op.mutation())
    })
}

/// `limits apply` (module documentation): the read, the canonical comparison, then at most one conditional write.
fn limits_apply(
    c: &BucketCall,
    (cfg, creds): (&rustls::ClientConfig, &Credentials),
    body: &[u8],
    dry_run: bool,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    use crate::remote::declarative::{
        VALIDATED_BY_NONE, compare, dry_run_line, patch_text, unchanged_line,
    };
    let label = c.op.label();
    let Some(change) = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .filter(serde_json::Value::is_object)
    else {
        let _ = writeln!(err, "nv-stxctl: {label}: the file is not one JSON object");
        return EXIT_USAGE;
    };
    let get = BucketCall {
        op: BucketOp::LimitsGet,
        ..c.clone()
    };
    let answer = match limits_exchange(&get, (cfg, creds), &[], err) {
        Ok(a) => a,
        Err(code) => return code,
    };
    let (generation, view) = match classify(&get, &answer) {
        Ok(Outcome::Limits {
            generation,
            document,
        }) => (generation, document),
        Ok(_) => return EXIT_INTERNAL,
        Err((code, line)) => {
            // a refused read (403 for anyone but the owner) exits by it; nothing was written
            let _ = writeln!(err, "nv-stxctl: {}: {line}", get.op.label());
            return code;
        }
    };
    let Some(current) = serde_json::from_slice::<serde_json::Value>(&view)
        .ok()
        .as_ref()
        .and_then(configured_terms)
    else {
        let _ = writeln!(
            err,
            "nv-stxctl: {label}: HTTP 200 is not a limits view with its dimensions"
        );
        return EXIT_INTERNAL;
    };
    let (changed, patch) = match after_change(&current, &change) {
        Some(wanted) => {
            let (changed, patch) = compare(&current, &wanted, &[]);
            (changed, Some(patch))
        }
        None => (true, None),
    };
    let (g, tag) = (generation.to_string(), format!("lim-{generation}"));
    if dry_run {
        // CP-021 has no limits validate operation: a client diff only, nothing sent after the read
        let _ = writeln!(
            out,
            "{}",
            dry_run_line(
                (changed, &g, &tag),
                (&patch_text(patch.as_deref()), "[]"),
                "none",
                &serde_json::Value::from(VALIDATED_BY_NONE).to_string(),
            )
        );
        return 0;
    }
    if !changed {
        let _ = writeln!(out, "{}", unchanged_line(&g));
        return 0;
    }
    let BucketOp::LimitsApply { file, .. } = &c.op else {
        return EXIT_INTERNAL;
    };
    let put = BucketCall {
        op: BucketOp::LimitsPut {
            file: file.clone(),
            if_match: generation,
        },
        ..c.clone()
    };
    // one write, whatever it answers: never a retry, a re-read or a send at another generation
    let answer = match limits_exchange(&put, (cfg, creds), body, err) {
        Ok(a) => a,
        Err(code) => return code,
    };
    match classify(&put, &answer) {
        Ok(Outcome::LimitsWritten { generation: next }) => {
            let _ = writeln!(
                out,
                "{{\"changed\":true,\"if_match\":{},\"unverifiable\":[],\"generation\":\"{next}\"}}",
                serde_json::Value::from(tag)
            );
            0
        }
        Ok(_) => EXIT_INTERNAL,
        Err((code, line)) => {
            // a stale generation is CP-021's 412: exit 6
            let _ = writeln!(err, "nv-stxctl: {}: {line}", put.op.label());
            code
        }
    }
}

/// Runs `c`, the credentials file's owner checked by `owned`.
pub(crate) fn run(
    c: &BucketCall,
    owned: &OwnerCheck,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let label = c.op.label();
    // every local input is checked before any connection: a put's body file
    let body = match body_of(&c.op) {
        Ok(b) => b,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {label}: {e}");
            return EXIT_USAGE;
        }
    };
    let cfg = match client_config(&c.ca) {
        Ok(cfg) => cfg,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return EXIT_USAGE;
        }
    };
    let creds = match load_credentials_from(&c.credentials, owned) {
        Ok(creds) => creds,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return EXIT_USAGE;
        }
    };
    // S2.19 slice 13: the declarative apply signs a read and at most one write
    if let BucketOp::LimitsApply { dry_run, .. } = &c.op {
        return limits_apply(c, (&cfg, &creds), &body, *dry_run, out, err);
    }
    let req = request(c, &creds, &now_amz_date(), &body);
    drop(creds);
    let cap = if c.op == BucketOp::List {
        LIST_RESPONSE_MAX
    } else {
        RESPONSE_MAX
    };
    let answer = match exchange_capped(&c.host, c.port, &c.sni, cfg, &req, cap) {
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
    match classify(c, &answer) {
        Ok(o) => {
            print(&o, c.json, out);
            0
        }
        Err((code, line)) => {
            let _ = writeln!(err, "nv-stxctl: {label}: {line}");
            code
        }
    }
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
