//! `nv-stxctl s3 identity-mappings set|show|delete|list` (S4.7, XO ruling (d)): the namespace owner manages the
//! namespace's identity mappings (the SEAM-14 §3.14 SID realm) over S3, the nv-stx extension CP-021 parses, not the
//! management API. The endpoint's namespace is the one acted on; only its owner is allowed (the lb refuses anyone else
//! 403).
//!
//! | Verb | Request | Prints |
//! |---|---|---|
//! | `set --subject S --sid S-1-…` | `PUT /?x-nv-stx-identity-mapping=S&x-nv-stx-sid=…` | the stored mapping |
//! | `show --subject S` | `GET /?x-nv-stx-identity-mapping=S` | the mapping (404 when none) |
//! | `delete --subject S` | `DELETE /?x-nv-stx-identity-mapping=S` | nothing on `204` |
//! | `list [--max-keys N] [--start-after S]` | `GET /?x-nv-stx-identity-mappings[&max-keys=N][&start-after=S]` | one line per mapping |
//!
//! Every verb also takes `--endpoint HOST:PORT --sni NAME --ca CA.pem --credentials FILE [--output json]`, with
//! `grant`'s transport, TLS, credentials-file and signing rules ([`super`]): the secret is read only from the 0600 file,
//! never argv or the environment, and nothing signed is printed.
//!
//! - A subject is `principal:<pr_…>` or `group:<gr_…>` (SEAM-02 canonical text); a SID is its canonical text,
//!   `S-1-<authority>-<sub>…` with 1 to 15 sub-authorities. Both are checked before any connection (exit 2), and so is
//!   `--max-keys` (1..=256).
//! - A mapping prints as `<subject>\t<sid>\t<valid from>\t<generation>`, or a JSON object with `--output json`; a
//!   listing prints one line per mapping and, when truncated, a stderr line naming the `--start-after` to continue
//!   with (JSON: `{"mappings":[…],"is_truncated":…,"next_start_after":…}`). A value of the answer outside its form is
//!   never printed: the answer is refused (a set's: exit 12, the mapping may have been written; a read's: exit 1).
//! - Any other answer is `grant`'s one stderr line (status, S3 `<Code>`, `x-nv-stx-error-code`) and exit code. No
//!   answer after a set or delete was sent is 12 (`outcome_unknown`); after a show or list, 13.

use std::io::Write;
use std::path::{Path, PathBuf};

use nv_stx_errors::map::cli::exit_code;
use nv_stx_errors::{Effect, ErrorKind};
use nv_stx_types::id::{GroupId, PrincipalId};
use rustls::pki_types::ServerName;

use super::{
    Answer, Credentials, REGION, SERVICE, ToSign, USER_AGENT, amz_date, canonical_query,
    client_config, endpoint, exchange, load_credentials_from, refused_exit, s3_code, sha256_hex,
    sign_v4, uri_encode,
};
use crate::remote::{EXIT_INTERNAL, EXIT_USAGE, OwnerCheck, transport_exit};
use crate::secrets::SecretSource;

/// The usage lines.
pub(crate) const USAGE: &str = "usage: nv-stxctl s3 identity-mappings set --subject <principal:pr_…|group:gr_…> --sid <S-1-…> <connection>\n       \
     nv-stxctl s3 identity-mappings show --subject <subject> <connection>\n       \
     nv-stxctl s3 identity-mappings delete --subject <subject> <connection>\n       \
     nv-stxctl s3 identity-mappings list [--max-keys <1..256>] [--start-after <subject>] <connection>\n       \
     <connection>: --endpoint <host>:<port> --sni <name> --ca <ca.pem> --credentials <file> [--output json]\n       \
     (--credentials: a 0600 file of access_key_id= and secret_access_key= lines; --credentials-ssm <parameter> for --credentials: the same lines through \
     the default profile's ssm_helper on the operator host)";

const MAPPING_QUERY: &str = "x-nv-stx-identity-mapping";
const SID_QUERY: &str = "x-nv-stx-sid";
const LIST_QUERY: &str = "x-nv-stx-identity-mappings";
/// The largest page the lb serves (CP-021's `LIST_MAX_KEYS`).
const LIST_MAX_KEYS: u16 = 256;
const MAX_SUB_AUTHORITIES: usize = 15;
const XML_DECL: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>";

/// What `identity-mappings` does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MappingOp {
    /// `set`: the subject's canonical text and the SID's.
    Set { subject: String, sid: String },
    /// `show`.
    Show { subject: String },
    /// `delete`.
    Delete { subject: String },
    /// `list`: the page size (absent: the server's 256) and where to resume.
    List {
        max_keys: Option<u16>,
        start_after: Option<String>,
    },
}

/// A parsed `identity-mappings` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MappingCall {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) sni: String,
    pub(crate) ca: PathBuf,
    /// `--credentials <file>` or `--credentials-ssm <name>` (S2.19 slice 2).
    pub(crate) credentials: SecretSource,
    pub(crate) op: MappingOp,
    pub(crate) json: bool,
}

/// Whether `argv` is an `s3 identity-mappings` verb.
pub(crate) fn is_identity_mappings(argv: &[&str]) -> bool {
    matches!(argv, ["s3", "identity-mappings", ..])
}

/// `principal:<pr_…>` or `group:<gr_…>`, each ID in SEAM-02 canonical text.
pub(crate) fn is_subject(s: &str) -> bool {
    if let Some(id) = s.strip_prefix("principal:") {
        return PrincipalId::parse_text(id).is_ok();
    }
    s.strip_prefix("group:")
        .is_some_and(|id| GroupId::parse_text(id).is_ok())
}

/// A canonical decimal (no sign, no leading zero) below `2^bits`.
fn canonical_decimal(s: &str, bits: u32) -> Option<u64> {
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse::<u64>().ok().filter(|v| *v < (1u64 << bits))
}

/// A SID's canonical text (MS-DTYP §2.4.2.1, as nv-stx-auth's `Sid` renders it): `S-1-`, the identifier authority as
/// a canonical decimal below 2^32 or `0x` and 12 uppercase hex digits at or above it, then 1 to 15 sub-authorities, each
/// a canonical decimal below 2^32.
pub(crate) fn is_sid(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("S-1-") else {
        return false;
    };
    let mut parts = rest.split('-');
    let authority_ok = match parts.next() {
        Some(a) => match a.strip_prefix("0x") {
            Some(h) => {
                h.len() == 12
                    && h.bytes()
                        .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
                    && u64::from_str_radix(h, 16).is_ok_and(|v| v >= 1 << 32)
            }
            None => canonical_decimal(a, 32).is_some(),
        },
        None => false,
    };
    let subs: Vec<&str> = parts.collect();
    authority_ok
        && (1..=MAX_SUB_AUTHORITIES).contains(&subs.len())
        && subs.iter().all(|p| canonical_decimal(p, 32).is_some())
}

/// [`parse_argv_with`] with no SSM helper.
///
/// # Errors
/// A usage message; nothing is read or sent.
#[cfg(test)]
pub(crate) fn parse_argv(argv: &[&str]) -> Result<MappingCall, String> {
    parse_argv_with(argv, None)
}

/// Parses `s3 identity-mappings set|show|delete|list …`.
///
/// # Errors
/// A usage message; nothing is read or sent.
pub(crate) fn parse_argv_with(argv: &[&str], helper: Option<&Path>) -> Result<MappingCall, String> {
    let (verb, rest) = match argv {
        [
            "s3",
            "identity-mappings",
            verb @ ("set" | "show" | "delete" | "list"),
            rest @ ..,
        ] => (*verb, rest),
        _ => return Err("s3 identity-mappings takes set, show, delete or list".to_owned()),
    };
    let own: &[&str] = match verb {
        "set" => &["--subject", "--sid"],
        "show" | "delete" => &["--subject"],
        _ => &["--max-keys", "--start-after"],
    };
    let common = [
        "--endpoint",
        "--sni",
        "--ca",
        "--credentials",
        "--credentials-ssm",
        "--output",
    ];
    let mut flags: Vec<(&str, &str)> = Vec::new();
    let mut it = rest.iter();
    while let Some(&flag) = it.next() {
        if !own.contains(&flag) && !common.contains(&flag) {
            return Err(format!("identity-mappings {verb}: unknown argument {flag}"));
        }
        if flags.iter().any(|(f, _)| *f == flag) {
            return Err(format!("identity-mappings {verb}: {flag} given twice"));
        }
        let value = *it
            .next()
            .ok_or_else(|| format!("identity-mappings {verb}: {flag} needs a value"))?;
        flags.push((flag, value));
    }
    let find = |f: &str| flags.iter().find(|(n, _)| *n == f).map(|(_, v)| *v);
    let get = |f: &str| find(f).ok_or_else(|| format!("identity-mappings {verb}: {f} is required"));
    let (host, port) = endpoint(get("--endpoint")?)
        .ok_or_else(|| format!("identity-mappings {verb}: --endpoint must be <host>:<port>"))?;
    let sni = get("--sni")?;
    if !matches!(ServerName::try_from(sni), Ok(ServerName::DnsName(_))) {
        return Err(format!(
            "identity-mappings {verb}: --sni must be a DNS name (the S3 endpoint's name)"
        ));
    }
    let subject = |f: &str| -> Result<String, String> {
        let s = get(f)?;
        if is_subject(s) {
            Ok(s.to_owned())
        } else {
            Err(format!(
                "identity-mappings {verb}: {f} must be principal:<pr_…> or group:<gr_…>"
            ))
        }
    };
    let op = match verb {
        "set" => {
            let sid = get("--sid")?;
            if !is_sid(sid) {
                return Err(format!(
                    "identity-mappings {verb}: --sid must be a canonical SID (S-1-<authority>-<sub>…, 1 to 15 \
                     sub-authorities)"
                ));
            }
            MappingOp::Set {
                subject: subject("--subject")?,
                sid: sid.to_owned(),
            }
        }
        "show" => MappingOp::Show {
            subject: subject("--subject")?,
        },
        "delete" => MappingOp::Delete {
            subject: subject("--subject")?,
        },
        _ => {
            let max_keys = match find("--max-keys") {
                None => None,
                Some(n) => Some(
                    canonical_decimal(n, 16)
                        .and_then(|v| u16::try_from(v).ok())
                        .filter(|v| (1..=LIST_MAX_KEYS).contains(v))
                        .ok_or_else(|| {
                            format!(
                                "identity-mappings {verb}: --max-keys must be 1 to {LIST_MAX_KEYS}"
                            )
                        })?,
                ),
            };
            let start_after = match find("--start-after") {
                None => None,
                Some(_) => Some(subject("--start-after")?),
            };
            MappingOp::List {
                max_keys,
                start_after,
            }
        }
    };
    let json = match find("--output") {
        None | Some("table") => false,
        Some("json") => true,
        Some(_) => {
            return Err(format!(
                "identity-mappings {verb}: --output must be table or json"
            ));
        }
    };
    Ok(MappingCall {
        host,
        port,
        sni: sni.to_owned(),
        ca: PathBuf::from(get("--ca")?),
        credentials: super::credentials_source(
            &format!("identity-mappings {verb}"),
            find("--credentials"),
            find("--credentials-ssm"),
            helper,
        )?,
        op,
        json,
    })
}

/// The method and query pairs of `op`.
fn method_and_query(op: &MappingOp) -> (&'static str, Vec<(&'static str, String)>) {
    match op {
        MappingOp::Set { subject, sid } => (
            "PUT",
            vec![(MAPPING_QUERY, subject.clone()), (SID_QUERY, sid.clone())],
        ),
        MappingOp::Show { subject } => ("GET", vec![(MAPPING_QUERY, subject.clone())]),
        MappingOp::Delete { subject } => ("DELETE", vec![(MAPPING_QUERY, subject.clone())]),
        MappingOp::List {
            max_keys,
            start_after,
        } => {
            let mut q = vec![(LIST_QUERY, String::new())];
            if let Some(n) = max_keys {
                q.push(("max-keys", n.to_string()));
            }
            if let Some(s) = start_after {
                q.push(("start-after", s.clone()));
            }
            ("GET", q)
        }
    }
}

/// The request head for `c` at `amz_date`, signed with `creds` (`grant`'s shape, on the service path `/`). It holds
/// the `Authorization` header: never print it.
pub(crate) fn request_head(c: &MappingCall, creds: &Credentials, amz_date: &str) -> String {
    let (method, query) = method_and_query(&c.op);
    let query: Vec<(&str, &str)> = query.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let path = "/";
    let host = format!("{}:{}", c.sni, c.port);
    let empty = sha256_hex(b"");
    let auth = sign_v4(
        &ToSign {
            method,
            path,
            query: &query,
            headers: &[
                ("host", &host),
                ("x-amz-content-sha256", &empty),
                ("x-amz-date", amz_date),
            ],
            payload_sha256: &empty,
        },
        creds,
        REGION,
        SERVICE,
        amz_date,
    );
    format!(
        "{method} {}?{} HTTP/1.1\r\nHost: {host}\r\nx-amz-date: {amz_date}\r\nx-amz-content-sha256: {empty}\r\n\
         Authorization: {auth}\r\nContent-Length: 0\r\nUser-Agent: {USER_AGENT}\r\nConnection: close\r\n\r\n",
        uri_encode(path, true),
        canonical_query(&query)
    )
}

/// One mapping as the server rendered it, each value checked against its form.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct Mapping {
    pub(crate) subject: String,
    pub(crate) sid: String,
    pub(crate) valid_from: String,
    pub(crate) valid_until: Option<String>,
    pub(crate) admin: String,
    pub(crate) generation: u64,
}

/// What an answer means: a mapping (set, show), a page (list), nothing (delete).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Outcome {
    Mapping(Mapping),
    Page {
        mappings: Vec<Mapping>,
        truncated: bool,
        next_start_after: Option<String>,
    },
    Deleted,
}

/// The text between `<tag>` and `</tag>` at the start of `s`, and what follows it.
fn element<'a>(s: &'a str, tag: &str) -> Option<(&'a str, &'a str)> {
    let rest = s.strip_prefix(&format!("<{tag}>"))?;
    let (inner, after) = rest.split_once(&format!("</{tag}>"))?;
    Some((inner, after))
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

/// One `<IdentityMapping>` element at the start of `s`, and what follows it.
fn mapping(s: &str) -> Option<(Mapping, &str)> {
    let (inner, after) = element(s, "IdentityMapping")?;
    let (subject, r) = element(inner, "Subject")?;
    let (sid, r) = element(r, "Sid")?;
    let (valid_from, r) = element(r, "ValidFrom")?;
    let (valid_until, r) = match element(r, "ValidUntil") {
        Some((v, r)) => (Some(v), r),
        None => (None, r),
    };
    let (admin, r) = element(r, "Admin")?;
    let (generation, r) = element(r, "Generation")?;
    let ok = r.is_empty()
        && is_subject(subject)
        && is_sid(sid)
        && is_time(valid_from)
        && valid_until.is_none_or(is_time)
        && PrincipalId::parse_text(admin).is_ok();
    let generation = canonical_decimal(generation, 63).filter(|g| *g > 0)?;
    ok.then(|| {
        (
            Mapping {
                subject: subject.to_owned(),
                sid: sid.to_owned(),
                valid_from: valid_from.to_owned(),
                valid_until: valid_until.map(str::to_owned),
                admin: admin.to_owned(),
                generation,
            },
            after,
        )
    })
}

/// A ListIdentityMappings document.
fn page(body: &str) -> Option<Outcome> {
    let (inner, after) = element(body.strip_prefix(XML_DECL)?, "ListIdentityMappingsResult")?;
    if !after.is_empty() {
        return None;
    }
    let (truncated, r) = element(inner, "IsTruncated")?;
    let truncated = match truncated {
        "true" => true,
        "false" => false,
        _ => return None,
    };
    let (_, mut r) = element(r, "MaxKeys")?;
    if let Some((s, rest)) = element(r, "StartAfter") {
        if !is_subject(s) {
            return None;
        }
        r = rest;
    }
    let mut mappings = Vec::new();
    while r.starts_with("<IdentityMapping>") {
        let (m, rest) = mapping(r)?;
        mappings.push(m);
        r = rest;
    }
    let next_start_after = match element(r, "NextStartAfter") {
        Some((s, rest)) if truncated && is_subject(s) && rest.is_empty() => Some(s.to_owned()),
        None if !truncated && r.is_empty() => None,
        _ => return None,
    };
    Some(Outcome::Page {
        mappings,
        truncated,
        next_start_after,
    })
}

/// What an answer means for `op`, or `Err((exit, line))` with one stderr line naming the status and the well-formed
/// codes only (`grant`'s rules).
pub(crate) fn classify(op: &MappingOp, a: &Answer) -> Result<Outcome, (u8, String)> {
    let body = std::str::from_utf8(&a.body).ok();
    match (op, a.status) {
        (MappingOp::Set { .. } | MappingOp::Show { .. }, 200) => body
            .and_then(|b| b.strip_prefix(XML_DECL))
            .and_then(mapping)
            .filter(|(_, rest)| rest.is_empty())
            .map(|(m, _)| Outcome::Mapping(m))
            .ok_or_else(|| {
                // SEAM-20 INV-ERR-14: a set answered with no readable mapping may have written it (effect unknown)
                let exit = if matches!(op, MappingOp::Set { .. }) {
                    exit_code(ErrorKind::Internal, Effect::Unknown).unwrap_or(EXIT_INTERNAL)
                } else {
                    EXIT_INTERNAL
                };
                (
                    exit,
                    "HTTP 200 is not an IdentityMapping document".to_owned(),
                )
            }),
        (MappingOp::List { .. }, 200) => body.and_then(page).ok_or_else(|| {
            (
                EXIT_INTERNAL,
                "HTTP 200 is not a ListIdentityMappingsResult document".to_owned(),
            )
        }),
        (MappingOp::Delete { .. }, 204) => Ok(Outcome::Deleted),
        (MappingOp::Set { .. }, s) if (200..300).contains(&s) => Err((
            exit_code(ErrorKind::Internal, Effect::Unknown).unwrap_or(EXIT_INTERNAL),
            format!("HTTP {s} is not the expected answer (the mapping may have been written)"),
        )),
        (_, s) if (200..300).contains(&s) => Err((
            EXIT_INTERNAL,
            format!("HTTP {s} is not the expected answer"),
        )),
        (_, s) => {
            let header = a.error_code.as_deref().filter(|c| {
                (1..=64).contains(&c.len())
                    && c.bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            });
            let mut line = format!("HTTP {s}");
            if let Some(c) = s3_code(&a.body) {
                line.push_str(&format!(", Code {c}"));
            }
            if let Some(c) = header {
                line.push_str(&format!(", x-nv-stx-error-code {c}"));
            }
            let exit = if s3_code(&a.body) == Some("SlowDown") && header.is_none() {
                exit_code(ErrorKind::Overloaded, Effect::None).unwrap_or(EXIT_INTERNAL)
            } else {
                refused_exit(s, header)
            };
            Err((exit, line))
        }
    }
}

fn verb(op: &MappingOp) -> &'static str {
    match op {
        MappingOp::Set { .. } => "set",
        MappingOp::Show { .. } => "show",
        MappingOp::Delete { .. } => "delete",
        MappingOp::List { .. } => "list",
    }
}

fn line(m: &Mapping) -> String {
    format!(
        "{}\t{}\t{}\t{}",
        m.subject, m.sid, m.valid_from, m.generation
    )
}

/// Runs `c`, the credentials file's owner checked by `owned`.
pub(crate) fn run(
    c: &MappingCall,
    owned: &OwnerCheck,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let verb = verb(&c.op);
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
    // SigV4's `x-amz-date` is the client's own wall clock by definition (the server bounds the skew); it decides
    // nothing here, so it is not SEAM-06 trusted time (as `grant`)
    #[allow(clippy::disallowed_methods)]
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let head = request_head(c, &creds, &amz_date(now));
    drop(creds);
    let mutation = matches!(c.op, MappingOp::Set { .. } | MappingOp::Delete { .. });
    let answer = match exchange(&c.host, c.port, &c.sni, cfg, head.as_bytes()) {
        Ok(a) => a,
        Err(f) => {
            let what = if f.sent {
                "no response"
            } else {
                "no verified connection"
            };
            let _ = writeln!(
                err,
                "nv-stxctl: identity-mappings {verb}: {}:{}: {what}: {}",
                c.host, c.port, f.msg
            );
            return transport_exit(&f, mutation);
        }
    };
    match classify(&c.op, &answer) {
        Ok(Outcome::Mapping(m)) => {
            let text = if c.json {
                serde_json::to_string(&m).unwrap_or_default()
            } else {
                line(&m)
            };
            let _ = writeln!(out, "{text}");
            0
        }
        Ok(Outcome::Page {
            mappings,
            truncated,
            next_start_after,
        }) => {
            if c.json {
                let doc = serde_json::json!({
                    "mappings": mappings,
                    "is_truncated": truncated,
                    "next_start_after": next_start_after,
                });
                let _ = writeln!(out, "{doc}");
            } else {
                for m in &mappings {
                    let _ = writeln!(out, "{}", line(m));
                }
                if let Some(next) = next_start_after {
                    let _ = writeln!(
                        err,
                        "nv-stxctl: identity-mappings list: truncated; continue with --start-after {next}"
                    );
                }
            }
            0
        }
        Ok(Outcome::Deleted) => 0,
        Err((code, line)) => {
            let _ = writeln!(err, "nv-stxctl: identity-mappings {verb}: {line}");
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
