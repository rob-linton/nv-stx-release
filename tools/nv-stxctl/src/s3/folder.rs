//! `nv-stxctl s3 folder-security put|get|delete` (S4.7, WP-D3-07): the namespace owner manages one bucket prefix's
//! folder security (SEAM-03 FolderSecurity `0x40` and its SecurityDescriptor `0x41`) over S3, the nv-stx extension
//! CP-021 parses, not the management API. The endpoint's namespace is the one acted on; only its owner is allowed (the
//! lb refuses anyone else 403).
//!
//! | Verb | Request | Prints |
//! |---|---|---|
//! | `put --bucket B --prefix P --descriptor FILE` | `PUT /B?x-nv-stx-folder-security=P`, the file's bytes | the two generations |
//! | `get --bucket B --prefix P --out FILE` | `GET /B?x-nv-stx-folder-security=P` | the two generations; the bytes go to FILE |
//! | `delete --bucket B --prefix P` | `DELETE /B?x-nv-stx-folder-security=P` | nothing on `204` |
//!
//! Every verb also takes `--endpoint HOST:PORT --sni NAME --ca CA.pem --credentials FILE [--output json]`, with
//! `grant`'s transport, TLS, credentials-file and signing rules ([`super`]): the secret is read only from the 0600 file,
//! never argv or the environment, and nothing signed is printed.
//!
//! - The descriptor is the SEAM-14 canonical self-relative security descriptor in its binary form (never SDDL), read
//!   from a regular file of 1 to [`DESCRIPTOR_MAX`] bytes; a larger file is refused without being read past the bound.
//!   The lb validates it and stores its canonical bytes; this tool never interprets it.
//! - The bucket is a SEAM-02 `BucketName` and the prefix 1 to 1,024 bytes with no control character; `a`, `a/` and
//!   `a/b` are distinct folders. Both are checked before any connection (exit 2), and so are the descriptor file and
//!   `get`'s `--out`, which must not exist (it is created new, mode 0600, only once the answer is read).
//! - The answer's generations print as `<descriptor_generation>\t<guard_generation>`, or a JSON object with
//!   `--output json`. An answer outside its form is never printed: it is refused (a put's: exit 12, the descriptor may
//!   have been written; a get's: exit 1).
//! - Any other answer is `grant`'s one stderr line (status, S3 `<Code>`, `x-nv-stx-error-code`) and exit code. No
//!   answer after a put or delete was sent is 12 (`outcome_unknown`); after a get, 13.

use std::io::{Read as _, Write};
use std::path::{Path, PathBuf};

use nv_stx_errors::map::cli::exit_code;
use nv_stx_errors::{Effect, ErrorKind};
use nv_stx_types::name::BucketName;
use rustls::pki_types::ServerName;

use super::{
    Answer, Credentials, REGION, SERVICE, ToSign, USER_AGENT, amz_date, canonical_query,
    client_config, endpoint, exchange, load_credentials_from, refused_exit, s3_code, sha256_hex,
    sign_v4, uri_encode,
};
use crate::remote::{EXIT_INTERNAL, EXIT_USAGE, OwnerCheck, transport_exit};
use crate::secrets::SecretSource;

/// The usage lines.
pub(crate) const USAGE: &str = "usage: nv-stxctl s3 folder-security put --bucket <name> --prefix <prefix> --descriptor <file> <connection>\n       \
     nv-stxctl s3 folder-security get --bucket <name> --prefix <prefix> --out <new file> <connection>\n       \
     nv-stxctl s3 folder-security delete --bucket <name> --prefix <prefix> <connection>\n       \
     <connection>: --endpoint <host>:<port> --sni <name> --ca <ca.pem> --credentials <file> [--output json]\n       \
     (--descriptor: a binary self-relative security descriptor of 1 to 61440 bytes; --credentials: a 0600 file of \
     access_key_id= and secret_access_key= lines; --credentials-ssm <parameter> for --credentials: the same lines through \
     the default profile's ssm_helper on the operator host)";

const FOLDER_QUERY: &str = "x-nv-stx-folder-security";
/// The largest descriptor the lb accepts: 60 KiB (SEAM-03 SecurityDescriptor `0x41` `canonical`).
pub(crate) const DESCRIPTOR_MAX: usize = 61_440;
/// The longest prefix: an object key's bound (SEAM-07 INV-S3-10).
pub(crate) const PREFIX_MAX: usize = 1_024;
const DESCRIPTOR_GENERATION: &str = "x-nv-stx-descriptor-generation";
const GUARD_GENERATION: &str = "x-nv-stx-guard-generation";
const OCTET_STREAM: &str = "application/octet-stream";

/// What `folder-security` does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FolderOp {
    /// `put`: the descriptor file (read before the connection).
    Put { descriptor: PathBuf },
    /// `get`: the file the stored bytes are written to, created new.
    Get { out: PathBuf },
    /// `delete`.
    Delete,
}

/// A parsed `folder-security` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FolderCall {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) sni: String,
    pub(crate) ca: PathBuf,
    /// `--credentials <file>` or `--credentials-ssm <name>` (S2.19 slice 2).
    pub(crate) credentials: SecretSource,
    pub(crate) bucket: String,
    pub(crate) prefix: String,
    pub(crate) op: FolderOp,
    pub(crate) json: bool,
}

/// Whether `argv` is an `s3 folder-security` verb.
pub(crate) fn is_folder_security(argv: &[&str]) -> bool {
    matches!(argv, ["s3", "folder-security", ..])
}

/// A prefix the lb takes: 1 to [`PREFIX_MAX`] bytes, no control character (NUL included).
pub(crate) fn is_prefix(p: &str) -> bool {
    (1..=PREFIX_MAX).contains(&p.len()) && !p.chars().any(char::is_control)
}

/// [`parse_argv_with`] with no SSM helper.
///
/// # Errors
/// A usage message; nothing is read or sent.
#[cfg(test)]
pub(crate) fn parse_argv(argv: &[&str]) -> Result<FolderCall, String> {
    parse_argv_with(argv, None)
}

/// Parses `s3 folder-security put|get|delete …`. No file is read: the descriptor and `--out` are checked by [`run`]
/// before any connection.
///
/// # Errors
/// A usage message; nothing is read or sent.
pub(crate) fn parse_argv_with(argv: &[&str], helper: Option<&Path>) -> Result<FolderCall, String> {
    let (verb, rest) = match argv {
        [
            "s3",
            "folder-security",
            verb @ ("put" | "get" | "delete"),
            rest @ ..,
        ] => (*verb, rest),
        _ => return Err("s3 folder-security takes put, get or delete".to_owned()),
    };
    let own: &[&str] = match verb {
        "put" => &["--bucket", "--prefix", "--descriptor"],
        "get" => &["--bucket", "--prefix", "--out"],
        _ => &["--bucket", "--prefix"],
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
            return Err(format!("folder-security {verb}: unknown argument {flag}"));
        }
        if flags.iter().any(|(f, _)| *f == flag) {
            return Err(format!("folder-security {verb}: {flag} given twice"));
        }
        let value = *it
            .next()
            .ok_or_else(|| format!("folder-security {verb}: {flag} needs a value"))?;
        flags.push((flag, value));
    }
    let find = |f: &str| flags.iter().find(|(n, _)| *n == f).map(|(_, v)| *v);
    let get = |f: &str| find(f).ok_or_else(|| format!("folder-security {verb}: {f} is required"));
    let (host, port) = endpoint(get("--endpoint")?)
        .ok_or_else(|| format!("folder-security {verb}: --endpoint must be <host>:<port>"))?;
    let sni = get("--sni")?;
    if !matches!(ServerName::try_from(sni), Ok(ServerName::DnsName(_))) {
        return Err(format!(
            "folder-security {verb}: --sni must be a DNS name (the S3 endpoint's name)"
        ));
    }
    let bucket = get("--bucket")?;
    BucketName::new(bucket)
        .map_err(|_| format!("folder-security {verb}: --bucket is not a valid bucket name"))?;
    let prefix = get("--prefix")?;
    if !is_prefix(prefix) {
        return Err(format!(
            "folder-security {verb}: --prefix must be 1 to {PREFIX_MAX} bytes with no control character"
        ));
    }
    let op = match verb {
        "put" => FolderOp::Put {
            descriptor: PathBuf::from(get("--descriptor")?),
        },
        "get" => FolderOp::Get {
            out: PathBuf::from(get("--out")?),
        },
        _ => FolderOp::Delete,
    };
    let json = match find("--output") {
        None | Some("table") => false,
        Some("json") => true,
        Some(_) => {
            return Err(format!(
                "folder-security {verb}: --output must be table or json"
            ));
        }
    };
    Ok(FolderCall {
        host,
        port,
        sni: sni.to_owned(),
        ca: PathBuf::from(get("--ca")?),
        credentials: super::credentials_source(
            &format!("folder-security {verb}"),
            find("--credentials"),
            find("--credentials-ssm"),
            helper,
        )?,
        bucket: bucket.to_owned(),
        prefix: prefix.to_owned(),
        op,
        json,
    })
}

/// The descriptor file's bytes: a regular file of 1 to [`DESCRIPTOR_MAX`] bytes, read at most one byte past the bound,
/// so a larger file is refused without being read whole.
///
/// # Errors
/// A usage message naming the file (never its bytes).
pub(crate) fn read_descriptor(path: &Path) -> Result<Vec<u8>, String> {
    let shown = path.display();
    let f = std::fs::File::open(path).map_err(|e| format!("cannot read {shown}: {e}"))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("cannot read {shown}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{shown} is not a regular file"));
    }
    let mut bytes = Vec::new();
    let bound = u64::try_from(DESCRIPTOR_MAX)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    f.take(bound)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read {shown}: {e}"))?;
    if bytes.is_empty() || bytes.len() > DESCRIPTOR_MAX {
        return Err(format!(
            "{shown} must hold 1 to {DESCRIPTOR_MAX} bytes (a binary security descriptor)"
        ));
    }
    Ok(bytes)
}

fn method(op: &FolderOp) -> &'static str {
    match op {
        FolderOp::Put { .. } => "PUT",
        FolderOp::Get { .. } => "GET",
        FolderOp::Delete => "DELETE",
    }
}

/// The request for `c` at `amz_date`, signed with `creds` (`grant`'s shape, on the bucket path), with `body` (a put's
/// descriptor; empty otherwise) after the head. It holds the `Authorization` header: never print it.
pub(crate) fn request(c: &FolderCall, creds: &Credentials, amz_date: &str, body: &[u8]) -> Vec<u8> {
    let method = method(&c.op);
    let query = [(FOLDER_QUERY, c.prefix.as_str())];
    let path = format!("/{}", c.bucket);
    let host = format!("{}:{}", c.sni, c.port);
    let payload = sha256_hex(body);
    let auth = sign_v4(
        &ToSign {
            method,
            path: &path,
            query: &query,
            headers: &[
                ("host", &host),
                ("x-amz-content-sha256", &payload),
                ("x-amz-date", amz_date),
            ],
            payload_sha256: &payload,
        },
        creds,
        REGION,
        SERVICE,
        amz_date,
    );
    let content_type = if body.is_empty() {
        String::new()
    } else {
        format!("Content-Type: {OCTET_STREAM}\r\n")
    };
    let mut out = format!(
        "{method} {}?{} HTTP/1.1\r\nHost: {host}\r\nx-amz-date: {amz_date}\r\nx-amz-content-sha256: {payload}\r\n\
         Authorization: {auth}\r\n{content_type}Content-Length: {}\r\nUser-Agent: {USER_AGENT}\r\nConnection: close\r\n\r\n",
        uri_encode(&path, true),
        canonical_query(&query),
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

/// The two generations an answer names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub(crate) struct Generations {
    pub(crate) descriptor_generation: u64,
    pub(crate) guard_generation: u64,
}

/// What an answer means: the stored generations (put), the stored bytes and generations (get), nothing (delete).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Outcome {
    Stored(Generations),
    Read {
        generations: Generations,
        descriptor: Vec<u8>,
    },
    Deleted,
}

/// A canonical decimal (no sign, no leading zero) of at least 1 that fits a `u64`.
fn generation(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.starts_with('0') {
        return None;
    }
    s.parse::<u64>().ok().filter(|g| *g > 0)
}

/// The answer's two generation headers, each exactly once and canonical.
fn generations(a: &Answer) -> Option<Generations> {
    Some(Generations {
        descriptor_generation: generation(a.one_header(DESCRIPTOR_GENERATION)?)?,
        guard_generation: generation(a.one_header(GUARD_GENERATION)?)?,
    })
}

/// What an answer means for `op`, or `Err((exit, line))` with one stderr line naming the status and the well-formed
/// codes only (`grant`'s rules).
pub(crate) fn classify(op: &FolderOp, a: &Answer) -> Result<Outcome, (u8, String)> {
    // SEAM-20 INV-ERR-14: a put answered outside its form may have written the descriptor (effect unknown)
    let unknown = || exit_code(ErrorKind::Internal, Effect::Unknown).unwrap_or(EXIT_INTERNAL);
    match (op, a.status) {
        (FolderOp::Put { .. }, 200) => generations(a)
            .filter(|_| a.body.is_empty())
            .map(Outcome::Stored)
            .ok_or_else(|| {
                (
                    unknown(),
                    "HTTP 200 does not carry the stored generations (the descriptor may have been written)"
                        .to_owned(),
                )
            }),
        (FolderOp::Get { .. }, 200) => generations(a)
            .filter(|_| {
                a.one_header("content-type") == Some(OCTET_STREAM)
                    && (1..=DESCRIPTOR_MAX).contains(&a.body.len())
            })
            .map(|generations| Outcome::Read {
                generations,
                descriptor: a.body.clone(),
            })
            .ok_or_else(|| {
                (
                    EXIT_INTERNAL,
                    "HTTP 200 is not a stored security descriptor".to_owned(),
                )
            }),
        (FolderOp::Delete, 204) => Ok(Outcome::Deleted),
        (FolderOp::Put { .. }, s) if (200..300).contains(&s) => Err((
            unknown(),
            format!("HTTP {s} is not the expected answer (the descriptor may have been written)"),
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

fn verb(op: &FolderOp) -> &'static str {
    match op {
        FolderOp::Put { .. } => "put",
        FolderOp::Get { .. } => "get",
        FolderOp::Delete => "delete",
    }
}

fn print(g: Generations, json: bool, out: &mut impl Write) {
    let text = if json {
        serde_json::to_string(&g).unwrap_or_default()
    } else {
        format!("{}\t{}", g.descriptor_generation, g.guard_generation)
    };
    let _ = writeln!(out, "{text}");
}

/// Writes `bytes` to `path`, created new with mode 0600 (an existing path is never replaced).
fn write_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let shown = path.display();
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("cannot create {shown}: {e}"))?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("cannot write {shown}: {e}"))
}

/// Runs `c`, the credentials file's owner checked by `owned`.
pub(crate) fn run(
    c: &FolderCall,
    owned: &OwnerCheck,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let verb = verb(&c.op);
    let usage = |err: &mut dyn Write, e: &str| {
        let _ = writeln!(err, "nv-stxctl: folder-security {verb}: {e}");
        EXIT_USAGE
    };
    // every local input is checked before any connection: the descriptor's bytes, and a get's new output file
    let body = match &c.op {
        FolderOp::Put { descriptor } => match read_descriptor(descriptor) {
            Ok(b) => b,
            Err(e) => return usage(err, &e),
        },
        FolderOp::Get { out } if std::fs::symlink_metadata(out).is_ok() => {
            return usage(err, &format!("{} already exists", out.display()));
        }
        _ => Vec::new(),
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
    // SigV4's `x-amz-date` is the client's own wall clock by definition (the server bounds the skew); it decides
    // nothing here, so it is not SEAM-06 trusted time (as `grant`)
    #[allow(clippy::disallowed_methods)]
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let req = request(c, &creds, &amz_date(now), &body);
    drop(creds);
    let mutation = matches!(c.op, FolderOp::Put { .. } | FolderOp::Delete);
    let answer = match exchange(&c.host, c.port, &c.sni, cfg, &req) {
        Ok(a) => a,
        Err(f) => {
            let what = if f.sent {
                "no response"
            } else {
                "no verified connection"
            };
            let _ = writeln!(
                err,
                "nv-stxctl: folder-security {verb}: {}:{}: {what}: {}",
                c.host, c.port, f.msg
            );
            return transport_exit(&f, mutation);
        }
    };
    match classify(&c.op, &answer) {
        Ok(Outcome::Stored(g)) => {
            print(g, c.json, out);
            0
        }
        Ok(Outcome::Read {
            generations,
            descriptor,
        }) => {
            let FolderOp::Get { out: path } = &c.op else {
                return EXIT_INTERNAL;
            };
            if let Err(e) = write_new(path, &descriptor) {
                let _ = writeln!(err, "nv-stxctl: folder-security {verb}: {e}");
                return EXIT_INTERNAL;
            }
            print(generations, c.json, out);
            0
        }
        Ok(Outcome::Deleted) => 0,
        Err((code, line)) => {
            let _ = writeln!(err, "nv-stxctl: folder-security {verb}: {line}");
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
