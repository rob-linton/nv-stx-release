//! `nv-stxctl grant create|revoke` (WP-D2-05 task 2): a bucket owner creates and revokes a destination grant over S3
//! (SEAM-07, CP-021's CreateDestinationGrant and RevokeDestinationGrant), not the management API.
//!
//! `nv-stxctl grant create --endpoint HOST:PORT --sni NAME --ca CA.pem --credentials FILE --bucket NAME --release HEX64
//! [--allow-delete] [--output json]` sends `POST /{bucket}?x-nv-stx-destination-grants=<release digest>` and prints the
//! grant ID (`{"grant_id":"gt_…"}` with `--output json`). `--allow-delete` (S4.25) also sends the signed header
//! `x-nv-stx-grant-actions: mutation.delete`: the grant then names `nvstx:mutation.delete` beside
//! `nvstx:derived.create`, so the release's jobs may delete in the bucket; without it the grant only lets the release
//! write. `grant revoke … --grant gt_…` sends
//! `DELETE /{bucket}?x-nv-stx-destination-grant=<grant ID>` and prints nothing on `204`.
//!
//! (S3.9 1b) `grant create … --source-bucket NAME [--grantee pr_…]` adds the signed headers
//! `x-nv-stx-grant-source-bucket` and `x-nv-stx-grant-grantee` (both in SignedHeaders); a source bucket other than
//! `--bucket` needs `--grantee`. The answer shows them beside the grant ID (`source_bucket` and `grantee`). There is no
//! grant read over S3 yet, so this is the one place they are shown.
//!
//! - The S3 client is self-contained and blocking (std TCP, rustls): AWS SigV4 header signing (region `us-east-1`,
//!   service `s3`, signed headers `host`, `x-amz-content-sha256` = SHA-256 of the empty body, `x-amz-date`), the
//!   bed's `tools/bed/tenant-principal.py` `create_call` shape. `Host` is `<sni>:<port>`.
//! - TLS trusts only the certificates in `--ca` and verifies the server's name against `--sni` (a DNS name, sent as
//!   SNI). There is no option to skip verification, and no fallback to an unverified connection.
//! - `--credentials` is the bed's `s3obj.read_creds` file (`access_key_id=` and `secret_access_key=` lines): a regular
//!   file of mode 0600 or stricter that the caller owns ([`crate::remote::read_secret_file`]). The secret is never
//!   taken from argv or the environment, and it, the signing key, the canonical request, the string to sign and the
//!   `Authorization` header are never printed or logged. `--credentials-ssm <name>` (S2.19 slice 2, every S3 verb,
//!   [`credentials_source`]) reads the same lines through the `default_profile`'s `ssm_helper` on the operator host
//!   instead ([`crate::secrets`]); exactly one of the two is given.
//! - Arguments are checked before any connection: the release is exactly 64 lowercase hex digits, the grant a
//!   canonical SEAM-02 `DestinationGrantId`, the bucket a SEAM-02 `BucketName`.
//! - Any other answer is one stderr line: the HTTP status, the S3 `<Code>` and `x-nv-stx-error-code` when present and
//!   well formed, never the body. Exit codes (SEAM-20 §3.26): a registered `x-nv-stx-error-code` exits by its kind and
//!   default effect; otherwise by status (400 → 2, 401 → 3, 403 → 4, 404 → 5, 409/412 → 6, 429 or `SlowDown` → 11,
//!   501 → 9, any other 5xx → 10 for a revoke and 12 for a create, which is not idempotent and may have committed;
//!   anything else → 1). A refused handshake or connection is 13; no answer after the request was sent is 12
//!   (`outcome_unknown`: both verbs are mutations); usage, an unreadable CA file or a refused credentials file is 2; a
//!   create answered with any 2xx but a well-formed `CreateDestinationGrantResult` is 12 (the grant may exist:
//!   reconcile before a retry); a revoke's unexpected 2xx is 1.

use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::{digest, hmac};
use nv_stx_errors::map::cli::exit_code;
use nv_stx_errors::{Effect, ErrorKind};
use nv_stx_identity::cert::pem_certificates;
use nv_stx_mgmt_api::auth::Secret;
use nv_stx_types::id::{DestinationGrantId, PrincipalId};
use nv_stx_types::name::BucketName;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use crate::commands::lex;
use crate::remote::{
    EXIT_INTERNAL, EXIT_USAGE, Failure, OwnerCheck, read_secret_file, transport_exit,
};
use crate::secrets::SecretSource;

/// The usage lines.
pub(crate) const USAGE: &str = "usage: nv-stxctl grant create --endpoint <host>:<port> --sni <name> --ca <ca.pem> --credentials <file> --bucket <name> --release <64 hex> [--source-bucket <name>] [--grantee <pr_…>] [--allow-delete] [--output json]\n       \
     nv-stxctl grant revoke --endpoint <host>:<port> --sni <name> --ca <ca.pem> --credentials <file> --bucket <name> --grant <gt_…>\n       \
     (--credentials: a 0600 file of access_key_id= and secret_access_key= lines; or --credentials-ssm <parameter>: the same lines through the default profile's ssm_helper on the operator host)";
/// SEAM-07 `signing_region` (OD-S3-06).
const REGION: &str = "us-east-1";
const SERVICE: &str = "s3";
const ALGO: &str = "AWS4-HMAC-SHA256";
/// Connect, read and write deadline.
const IO_TIMEOUT: Duration = Duration::from_secs(30);
/// The response byte cap: both answers are a short document or none.
const MAX_RESPONSE: usize = 64 << 10;
const USER_AGENT: &str = concat!("nv-stxctl/", env!("CARGO_PKG_VERSION"));
const CREATE_QUERY: &str = "x-nv-stx-destination-grants";
const REVOKE_QUERY: &str = "x-nv-stx-destination-grant";
/// (S3.9 1b) CP-021's `GRANT_SOURCE_BUCKET_HEADER`, signed.
const SOURCE_BUCKET_HEADER: &str = "x-nv-stx-grant-source-bucket";
/// (S3.9 1b) CP-021's `GRANT_GRANTEE_HEADER`, signed.
const GRANTEE_HEADER: &str = "x-nv-stx-grant-grantee";
/// S4.25: the create header naming the grant's extra action, and its one value.
const ACTIONS_HEADER: &str = "x-nv-stx-grant-actions";
const ACTION_DELETE: &str = "mutation.delete";
const RESULT_HEAD: &str =
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?><CreateDestinationGrantResult><GrantId>";
const RESULT_TAIL: &str = "</GrantId></CreateDestinationGrantResult>";

/// What `grant` does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GrantOp {
    /// `grant create --release <hex> [--source-bucket <name>] [--grantee <pr_…>] [--allow-delete]`: the release digest,
    /// checked as 64 lowercase hex; (S3.9 1b) the source bucket (a bucket name) and the grantee (a canonical
    /// `PrincipalId`), each sent as a signed header; (S4.25) whether the grant also names `nvstx:mutation.delete`.
    Create {
        release: String,
        source_bucket: Option<String>,
        grantee: Option<PrincipalId>,
        allow_delete: bool,
    },
    /// `grant revoke --grant <gt_…>`.
    Revoke { grant: DestinationGrantId },
}

/// A parsed `grant` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Grant {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) sni: String,
    pub(crate) ca: PathBuf,
    /// `--credentials <file>` or `--credentials-ssm <name>` (S2.19 slice 2).
    pub(crate) credentials: SecretSource,
    pub(crate) bucket: String,
    pub(crate) op: GrantOp,
    pub(crate) json: bool,
}

/// Whether `argv` is a `grant` verb.
pub(crate) fn is_grant(argv: &[&str]) -> bool {
    argv.first() == Some(&"grant")
}

/// `HOST:PORT` (an IPv6 host in brackets): the host and a non-zero port.
fn endpoint(s: &str) -> Option<(String, u16)> {
    let (host, port) = s.rsplit_once(':')?;
    let host = match host.strip_prefix('[') {
        Some(h) => h.strip_suffix(']')?,
        None if host.contains(':') => return None,
        None => host,
    };
    let port = port.parse::<u16>().ok().filter(|p| *p != 0)?;
    (!host.is_empty()).then(|| (host.to_owned(), port))
}

/// Whether `s` is exactly 64 lowercase hex digits (CP-021's `create_destination_grant_args` rule).
fn release_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// Parses `grant create|revoke …` with no SSM helper.
///
/// # Errors
/// A usage message; nothing is read or sent.
#[cfg(test)]
pub(crate) fn parse_argv(argv: &[&str]) -> Result<Grant, String> {
    parse_argv_with(argv, None)
}

/// The credentials an S3 verb names (S2.19 slice 2): `--credentials <file>` or `--credentials-ssm <name>`, exactly one;
/// `helper` is the default profile's `ssm_helper`.
///
/// # Errors
/// A usage message prefixed by `label`, never echoing a value.
pub(crate) fn credentials_source(
    label: &str,
    file: Option<&str>,
    ssm: Option<&str>,
    helper: Option<&Path>,
) -> Result<SecretSource, String> {
    crate::secrets::source("--credentials", file, "--credentials-ssm", ssm, helper)
        .map_err(|e| format!("{label}: {e}"))?
        .ok_or_else(|| {
            format!(
                "{label}: --credentials is required (a 0600 file), or --credentials-ssm <parameter> instead"
            )
        })
}

/// Lexes the options of the S3 verb `words` (`rest`, the arguments after them) on that verb's command row (S2.19 slice
/// 1c, [`lex::Grammar::s3`]): exactly the flags the row declares, the connection options included, each in its
/// declared shape. A flag the row does not declare, a missing or empty value, or a flag given twice is refused, the
/// message prefixed by `label`.
///
/// # Errors
/// A usage message; nothing is read or sent.
pub(crate) fn lex_verb<'a>(
    words: &[&str],
    rest: &[&'a str],
    label: &str,
) -> Result<lex::Lexed<'a>, String> {
    lex::lex(rest, lex::Grammar::s3(words), |_| None).map_err(|e| format!("{label}: {e}"))
}

/// Parses `grant create|revoke …`; `helper` is the default profile's `ssm_helper`, which `--credentials-ssm` needs.
///
/// # Errors
/// A usage message; nothing is read or sent.
pub(crate) fn parse_argv_with(argv: &[&str], helper: Option<&Path>) -> Result<Grant, String> {
    let (create, rest) = match argv {
        ["grant", "create", rest @ ..] => (true, rest),
        ["grant", "revoke", rest @ ..] => (false, rest),
        _ => return Err("grant takes create or revoke".to_owned()),
    };
    // S2.19 slice 1c: exactly the flags the verb's row declares
    let lx = lex_verb(&argv[..argv.len() - rest.len()], rest, "grant")?;
    if let Some(w) = lx.words.first() {
        return Err(format!("grant: unknown argument {w}"));
    }
    let find = |f: &str| lx.declares(f).then(|| lx.one(f)).flatten();
    let get = |f: &str| find(f).ok_or_else(|| format!("grant: {f} is required"));
    let (host, port) =
        endpoint(get("--endpoint")?).ok_or("grant: --endpoint must be <host>:<port>")?;
    let sni = get("--sni")?;
    if !matches!(ServerName::try_from(sni), Ok(ServerName::DnsName(_))) {
        return Err("grant: --sni must be a DNS name (the S3 endpoint's name)".to_owned());
    }
    let bucket = get("--bucket")?;
    BucketName::new(bucket).map_err(|_| "grant: --bucket is not a valid bucket name".to_owned())?;
    let op = if create {
        let release = get("--release")?;
        if !release_digest(release) {
            return Err("grant: --release must be exactly 64 lowercase hex digits".to_owned());
        }
        // S3.9 1b: CP-021's head rules, checked before any connection
        let source_bucket = find("--source-bucket")
            .map(|s| {
                BucketName::new(s)
                    .map(|_| s.to_owned())
                    .map_err(|_| "grant: --source-bucket is not a valid bucket name".to_owned())
            })
            .transpose()?;
        let grantee = find("--grantee")
            .map(|p| {
                PrincipalId::parse_text(p)
                    .map_err(|_| "grant: --grantee is not a principal ID (pr_…)".to_owned())
            })
            .transpose()?;
        if source_bucket.as_deref().is_some_and(|s| s != bucket) && grantee.is_none() {
            return Err(
                "grant: --source-bucket naming another bucket needs --grantee (pr_…)".to_owned(),
            );
        }
        GrantOp::Create {
            release: release.to_owned(),
            source_bucket,
            grantee,
            allow_delete: lx.on("--allow-delete"),
        }
    } else {
        let grant = DestinationGrantId::parse_text(get("--grant")?)
            .map_err(|_| "grant: --grant is not a grant ID (gt_…)".to_owned())?;
        GrantOp::Revoke { grant }
    };
    let json = match find("--output") {
        None | Some("table") => false,
        Some("json") => true,
        Some(_) => return Err("grant: --output must be table or json".to_owned()),
    };
    Ok(Grant {
        host,
        port,
        sni: sni.to_owned(),
        ca: PathBuf::from(get("--ca")?),
        credentials: credentials_source(
            "grant",
            find("--credentials"),
            find("--credentials-ssm"),
            helper,
        )?,
        bucket: bucket.to_owned(),
        op,
        json,
    })
}

/// An S3 credential. The secret is a [`Secret`] (redacted `Debug`), so this type never prints it.
#[derive(Debug)]
pub(crate) struct Credentials {
    pub(crate) access_key_id: String,
    pub(crate) secret: Secret,
}

/// The credentials in `path` ([`read_secret_file`]'s rules), as `s3obj.read_creds` reads them: `key=value` lines,
/// `access_key_id` and `secret_access_key` both present and non-empty. Each value must be visible ASCII.
///
/// # Errors
/// A message naming the file, never its content.
pub(crate) fn load_credentials(path: &Path, owned: &OwnerCheck) -> Result<Credentials, String> {
    let text = Secret::new(read_secret_file(path, owned)?);
    parse_credentials(text.expose(), &path.display().to_string())
}

/// The credentials `src` names: [`load_credentials`] for a file; for `--credentials-ssm` (S2.19 slice 2) the same lines
/// from the profile's `ssm_helper` over a pipe ([`crate::secrets::fetch`]), under the same content rule.
///
/// # Errors
/// A message naming the file or the parameter, never a value.
pub(crate) fn load_credentials_from(
    src: &SecretSource,
    owned: &OwnerCheck,
) -> Result<Credentials, String> {
    match src {
        SecretSource::File(path) => load_credentials(path, owned),
        SecretSource::Ssm(r) => {
            let value = crate::secrets::fetch(r)?;
            // `fetch` holds the value to UTF-8
            let text = std::str::from_utf8(&value.0).unwrap_or("");
            parse_credentials(text, &src.shown())
        }
    }
}

/// The `access_key_id=` and `secret_access_key=` lines of `text`; `shown` names its source in the refusal.
fn parse_credentials(text: &str, shown: &str) -> Result<Credentials, String> {
    let (mut akid, mut secret) = (None, None);
    for line in text.lines() {
        match line.trim().split_once('=') {
            Some(("access_key_id", v)) => akid = Some(v),
            Some(("secret_access_key", v)) => secret = Some(v),
            _ => {}
        }
    }
    let visible = |v: &&str| !v.is_empty() && v.bytes().all(|b| (0x21..=0x7e).contains(&b));
    match (akid.filter(visible), secret.filter(visible)) {
        (Some(a), Some(s)) => Ok(Credentials {
            access_key_id: a.to_owned(),
            secret: Secret::new(s),
        }),
        _ => Err(format!(
            "{shown} must hold access_key_id= and secret_access_key= lines of visible ASCII"
        )),
    }
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter()
        .fold(String::with_capacity(b.len() * 2), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
}

fn sha256_hex(b: &[u8]) -> String {
    hex(digest::digest(&digest::SHA256, b).as_ref())
}

fn hmac_sha256(key: &[u8], msg: &str) -> hmac::Tag {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), msg.as_bytes())
}

/// RFC 3986 percent-encoding of everything outside the unreserved set (SigV4's `UriEncode`; `/` kept in a path).
fn uri_encode(s: &str, keep_slash: bool) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~')
            || (keep_slash && b == b'/')
        {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// The canonical query string: each name and value URI-encoded, sorted.
fn canonical_query(query: &[(&str, &str)]) -> String {
    let mut pairs: Vec<(String, String)> = query
        .iter()
        .map(|(k, v)| (uri_encode(k, false), uri_encode(v, false)))
        .collect();
    pairs.sort();
    pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// The request a SigV4 signature covers. `headers` are every signed header, names lowercase, values already trimmed.
pub(crate) struct ToSign<'a> {
    pub(crate) method: &'a str,
    pub(crate) path: &'a str,
    pub(crate) query: &'a [(&'a str, &'a str)],
    pub(crate) headers: &'a [(&'a str, &'a str)],
    pub(crate) payload_sha256: &'a str,
}

/// The SigV4 `Authorization` header value (AWS Signature Version 4, header form) of `r` for `region` and `service` at
/// `amz_date` (`YYYYMMDDTHHMMSSZ`). The value is a credential: never print it.
pub(crate) fn sign_v4(
    r: &ToSign<'_>,
    creds: &Credentials,
    region: &str,
    service: &str,
    amz_date: &str,
) -> String {
    let ToSign {
        method,
        path,
        query,
        headers,
        payload_sha256,
    } = *r;
    let mut hs: Vec<(&str, &str)> = headers.to_vec();
    hs.sort_unstable();
    let canonical_headers: String = hs.iter().map(|(n, v)| format!("{n}:{v}\n")).collect();
    let signed: Vec<&str> = hs.iter().map(|(n, _)| *n).collect();
    let signed = signed.join(";");
    let creq = format!(
        "{method}\n{}\n{}\n{canonical_headers}\n{signed}\n{payload_sha256}",
        uri_encode(path, true),
        canonical_query(query)
    );
    let date = amz_date.get(..8).unwrap_or(amz_date);
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let sts = format!(
        "{ALGO}\n{amz_date}\n{scope}\n{}",
        sha256_hex(creq.as_bytes())
    );
    let mut key = hmac_sha256(format!("AWS4{}", creds.secret.expose()).as_bytes(), date);
    for part in [region, service, "aws4_request"] {
        key = hmac_sha256(key.as_ref(), part);
    }
    let sig = hex(hmac_sha256(key.as_ref(), &sts).as_ref());
    format!(
        "{ALGO} Credential={}/{scope}, SignedHeaders={signed}, Signature={sig}",
        creds.access_key_id
    )
}

/// `YYYYMMDDTHHMMSSZ` of a Unix time (UTC; the proleptic Gregorian calendar, days-to-civil).
pub(crate) fn amz_date(unix: u64) -> String {
    let (days, secs) = (unix / 86_400, unix % 86_400);
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

/// The request head for `g` at `amz_date`, signed with `creds`. It holds the `Authorization` header: never print it.
pub(crate) fn request_head(g: &Grant, creds: &Credentials, amz_date: &str) -> String {
    let (method, name, value) = match &g.op {
        GrantOp::Create { release, .. } => ("POST", CREATE_QUERY, release.clone()),
        GrantOp::Revoke { grant } => ("DELETE", REVOKE_QUERY, grant.to_text()),
    };
    let path = format!("/{}", g.bucket);
    let host = format!("{}:{}", g.sni, g.port);
    let empty = sha256_hex(b"");
    let grantee = match &g.op {
        GrantOp::Create { grantee, .. } => grantee.map(|p| p.to_text()),
        GrantOp::Revoke { .. } => None,
    };
    let mut headers: Vec<(&str, &str)> = vec![
        ("host", &host),
        ("x-amz-content-sha256", &empty),
        ("x-amz-date", amz_date),
    ];
    // S3.9 1b: SEAM-07 INV-S3-25: every x-nv-stx-* header is in SignedHeaders (the lb refuses one unsigned)
    if let GrantOp::Create {
        source_bucket: Some(s),
        ..
    } = &g.op
    {
        headers.push((SOURCE_BUCKET_HEADER, s));
    }
    if let Some(p) = &grantee {
        headers.push((GRANTEE_HEADER, p));
    }
    // S4.25: the delete action, signed like the others
    if matches!(
        &g.op,
        GrantOp::Create {
            allow_delete: true,
            ..
        }
    ) {
        headers.push((ACTIONS_HEADER, ACTION_DELETE));
    }
    let auth = sign_v4(
        &ToSign {
            method,
            path: &path,
            query: &[(name, &value)],
            headers: &headers,
            payload_sha256: &empty,
        },
        creds,
        REGION,
        SERVICE,
        amz_date,
    );
    let extra: String = headers
        .iter()
        .skip(3)
        .map(|(n, v)| format!("{n}: {v}\r\n"))
        .collect();
    format!(
        "{method} {}?{} HTTP/1.1\r\nHost: {host}\r\nx-amz-date: {amz_date}\r\nx-amz-content-sha256: {empty}\r\n\
         {extra}Authorization: {auth}\r\nContent-Length: 0\r\nUser-Agent: {USER_AGENT}\r\nConnection: close\r\n\r\n",
        uri_encode(&path, true),
        canonical_query(&[(name, &value)])
    )
}

/// The client configuration: only the certificates in `ca` are trusted, by rustls' WebPKI server verifier (chain,
/// validity, the server name). There is no other constructor and no verification switch.
///
/// # Errors
/// A message naming the file.
pub(crate) fn client_config(ca: &Path) -> Result<ClientConfig, String> {
    let shown = ca.display();
    let pem = std::fs::read(ca).map_err(|e| format!("cannot read {shown}: {e}"))?;
    let certs =
        pem_certificates(&pem).map_err(|_| format!("{shown} is not a PEM certificate file"))?;
    let mut roots = RootCertStore::empty();
    for c in certs {
        roots
            .add(c)
            .map_err(|_| format!("{shown} holds a certificate that cannot be a trust anchor"))?;
    }
    ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())
        .map(|b| b.with_root_certificates(roots).with_no_client_auth())
}

/// An HTTP answer: the status, `x-nv-stx-error-code` if any, and the body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Answer {
    pub(crate) status: u16,
    pub(crate) error_code: Option<String>,
    pub(crate) body: Vec<u8>,
    /// (S4.7 folder security) Every header line, the name lowercased and the value trimmed, in order.
    pub(crate) headers: Vec<(String, String)>,
}

impl Answer {
    /// The one value of header `name` (lowercase); `None` when it is absent or repeated.
    pub(crate) fn one_header(&self, name: &str) -> Option<&str> {
        let mut it = self.headers.iter().filter(|(n, _)| n == name);
        let (_, v) = it.next()?;
        it.next().is_none().then_some(v.as_str())
    }
}

/// One request over a new connection to `host:port`, verified by `cfg` for `sni`; the handshake completes before
/// any request byte is written.
pub(crate) fn exchange(
    host: &str,
    port: u16,
    sni: &str,
    cfg: ClientConfig,
    head: &[u8],
) -> Result<Answer, Failure> {
    exchange_capped(host, port, sni, cfg, head, MAX_RESPONSE)
}

/// [`exchange`] with a response byte cap of `max` (S2.19 slice 4: a ListBuckets answer of up to 256 buckets can pass
/// the 64 KiB every other answer here fits in).
pub(crate) fn exchange_capped(
    host: &str,
    port: u16,
    sni: &str,
    cfg: ClientConfig,
    head: &[u8],
    max: usize,
) -> Result<Answer, Failure> {
    let unsent = |msg: String| Failure { msg, sent: false };
    let lost = |msg: String| Failure { msg, sent: true };
    // S2.19 slice 2: the envelope's endpoint (recorded only while an envelope is being built)
    crate::agent::seen_request(|| format!("https://{host}:{port}"), Some(head));
    let name = ServerName::try_from(sni.to_owned()).map_err(|e| unsent(format!("{sni}: {e}")))?;
    let addr = (host, port)
        .to_socket_addrs()
        .map_err(|e| unsent(format!("{host}: {e}")))?
        .next()
        .ok_or_else(|| unsent(format!("{host}: no address")))?;
    let tcp = TcpStream::connect_timeout(&addr, IO_TIMEOUT)
        .map_err(|e| unsent(format!("{addr}: {e}")))?;
    tcp.set_read_timeout(Some(IO_TIMEOUT))
        .map_err(|e| unsent(e.to_string()))?;
    tcp.set_write_timeout(Some(IO_TIMEOUT))
        .map_err(|e| unsent(e.to_string()))?;
    let conn = ClientConnection::new(Arc::new(cfg), name).map_err(|e| unsent(e.to_string()))?;
    let mut tls = StreamOwned::new(conn, tcp);
    // the handshake first: a refused certificate is told apart from a request that may have reached the server
    while tls.conn.is_handshaking() {
        tls.conn
            .complete_io(&mut tls.sock)
            .map_err(|e| unsent(e.to_string()))?;
    }
    tls.write_all(head).map_err(|e| lost(e.to_string()))?;
    tls.flush().map_err(|e| lost(e.to_string()))?;
    let mut resp = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match tls.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                resp.extend_from_slice(chunk.get(..n).unwrap_or_default());
                if resp.len() > max {
                    return Err(lost(format!("response larger than {} KiB", max >> 10)));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && !resp.is_empty() => break,
            Err(e) => return Err(lost(e.to_string())),
        }
    }
    let answer =
        parse_response(&resp).ok_or_else(|| lost("no complete HTTP response".to_owned()))?;
    let head_end = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(resp.len());
    crate::agent::seen_response(answer.status, resp.get(..head_end).unwrap_or_default());
    Ok(answer)
}

/// The status line, `x-nv-stx-error-code` and the body (cut to `Content-Length` when given) of a raw response.
pub(crate) fn parse_response(resp: &[u8]) -> Option<Answer> {
    let at = resp.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(resp.get(..at)?).ok()?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next()?;
    let status = status_line
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|_| status_line.starts_with("HTTP/1."))?;
    let mut body = resp.get(at.saturating_add(4)..)?.to_vec();
    let mut error_code = None;
    let mut headers = Vec::new();
    for line in lines {
        let (n, v) = line.split_once(':')?;
        headers.push((n.to_ascii_lowercase(), v.trim().to_owned()));
        if n.eq_ignore_ascii_case("x-nv-stx-error-code") {
            error_code = Some(v.trim().to_owned());
        } else if n.eq_ignore_ascii_case("content-length") {
            let len = v.trim().parse::<usize>().ok()?;
            body = body.get(..len)?.to_vec();
        }
    }
    Some(Answer {
        status,
        error_code,
        body,
        headers,
    })
}

/// The S3 `<Code>` of an error document, when it is 1-64 ASCII letters and digits (never other body text).
fn s3_code(body: &[u8]) -> Option<&str> {
    let s = std::str::from_utf8(body).ok()?;
    let (_, rest) = s.split_once("<Code>")?;
    let (code, _) = rest.split_once("</Code>")?;
    ((1..=64).contains(&code.len()) && code.bytes().all(|b| b.is_ascii_alphanumeric()))
        .then_some(code)
}

/// The exit code of a refused answer (SEAM-20 §3.26): a registered `x-nv-stx-error-code` by its kind and default
/// effect, else by the status.
fn refused_exit(status: u16, error_code: Option<&str>) -> u8 {
    if let Some(e) = error_code.and_then(nv_stx_errors::registry::lookup_name) {
        return exit_code(e.kind(), e.effect()).unwrap_or(EXIT_INTERNAL);
    }
    let kind = match status {
        400 => ErrorKind::InvalidArgument,
        401 => ErrorKind::Unauthenticated,
        403 => ErrorKind::PermissionDenied,
        404 => ErrorKind::NotFound,
        409 | 412 => ErrorKind::StateConflict,
        429 => ErrorKind::Overloaded,
        501 => ErrorKind::UnsupportedFeature,
        500..=599 => ErrorKind::ProviderUnavailable,
        _ => return EXIT_INTERNAL,
    };
    exit_code(kind, Effect::None).unwrap_or(EXIT_INTERNAL)
}

/// What an answer means for `op`: `Ok(Some(id))` a created grant, `Ok(None)` a revoke, `Err((exit, line))` anything
/// else, with one stderr line that names the status and the well-formed codes only.
pub(crate) fn classify(
    op: &GrantOp,
    a: &Answer,
) -> Result<Option<DestinationGrantId>, (u8, String)> {
    match (op, a.status) {
        (GrantOp::Create { .. }, 200) => std::str::from_utf8(&a.body)
            .ok()
            .and_then(|b| b.strip_prefix(RESULT_HEAD))
            .and_then(|b| b.strip_suffix(RESULT_TAIL))
            .and_then(|id| DestinationGrantId::parse_text(id).ok())
            .map(Some)
            .ok_or_else(|| {
                // SEAM-20 INV-ERR-26: (§3.26) the create committed or not, unknown (a 200 was sent): effect unknown
                // exits 12, so a caller reconciles (lists or revokes) before it retries a non-idempotent create
                (
                    exit_code(ErrorKind::Internal, Effect::Unknown).unwrap_or(EXIT_INTERNAL),
                    "HTTP 200 is not a CreateDestinationGrantResult (the grant may exist)"
                        .to_owned(),
                )
            }),
        (GrantOp::Revoke { .. }, 204) => Ok(None),
        // SEAM-20 INV-ERR-14: (§3.26) any other 2xx to a create may mean the grant exists, like a malformed 200
        (GrantOp::Create { .. }, s) if (200..300).contains(&s) => Err((
            exit_code(ErrorKind::Internal, Effect::Unknown).unwrap_or(EXIT_INTERNAL),
            format!("HTTP {s} is not the expected answer (the grant may exist)"),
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
            // SEAM-20 INV-ERR-14: (§3.26, review H1) a create is not idempotent (storage mints a new grant ID each
            // time), and a 5xx with no registered code cannot say whether it committed: S3 renders outcome_unknown,
            // internal and integrity_failure all as 500, and a 502/503/504 may come after dispatch. So it exits 12
            // (reconcile before any retry), never a "retry later". `SlowDown` alone is refused before any work (11).
            let unknown = matches!(op, GrantOp::Create { .. })
                && (500..=599).contains(&s)
                && s != 501
                && header
                    .and_then(nv_stx_errors::registry::lookup_name)
                    .is_none()
                && s3_code(&a.body) != Some("SlowDown");
            let exit = if unknown {
                exit_code(ErrorKind::Internal, Effect::Unknown).unwrap_or(EXIT_INTERNAL)
            } else if s3_code(&a.body) == Some("SlowDown") && header.is_none() {
                exit_code(ErrorKind::Overloaded, Effect::None).unwrap_or(EXIT_INTERNAL)
            } else {
                refused_exit(s, header)
            };
            Err((exit, line))
        }
    }
}

/// Runs `g`, the credentials file's owner checked by `owned`.
pub(crate) fn run(g: &Grant, owned: &OwnerCheck, out: &mut impl Write, err: &mut impl Write) -> u8 {
    let cfg = match client_config(&g.ca) {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return EXIT_USAGE;
        }
    };
    let creds = match load_credentials_from(&g.credentials, owned) {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return EXIT_USAGE;
        }
    };
    // SigV4's `x-amz-date` is the client's own wall clock by definition (the server bounds the skew); it decides
    // nothing here, so it is not SEAM-06 trusted time. Same reasoning as the testkit's `epoch_s`.
    #[allow(clippy::disallowed_methods)]
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let head = request_head(g, &creds, &amz_date(now));
    drop(creds);
    let verb = match g.op {
        GrantOp::Create { .. } => "create",
        GrantOp::Revoke { .. } => "revoke",
    };
    let answer = match exchange(&g.host, g.port, &g.sni, cfg, head.as_bytes()) {
        Ok(a) => a,
        Err(f) => {
            let what = if f.sent {
                "no response"
            } else {
                "no verified connection"
            };
            let _ = writeln!(
                err,
                "nv-stxctl: grant {verb}: {}:{}: {what}: {}",
                g.host, g.port, f.msg
            );
            return transport_exit(&f, true);
        }
    };
    // S3.9 1b: a create shows the source bucket and grantee it named (the lb refused the create unless storage stored
    // both, by ID); absent ones are not shown, so a plain create prints exactly what it did before
    let (source_bucket, grantee) = match &g.op {
        GrantOp::Create {
            source_bucket,
            grantee,
            ..
        } => (source_bucket.clone(), grantee.map(|p| p.to_text())),
        GrantOp::Revoke { .. } => (None, None),
    };
    match classify(&g.op, &answer) {
        Ok(Some(id)) if g.json => {
            let mut doc = serde_json::json!({ "grant_id": id.to_text() });
            if let Some(s) = source_bucket {
                doc["source_bucket"] = s.into();
            }
            if let Some(p) = grantee {
                doc["grantee"] = p.into();
            }
            let _ = writeln!(out, "{doc}");
            0
        }
        Ok(Some(id)) => {
            let _ = writeln!(out, "{}", id.to_text());
            if let Some(s) = source_bucket {
                let _ = writeln!(out, "source_bucket {s}");
            }
            if let Some(p) = grantee {
                let _ = writeln!(out, "grantee {p}");
            }
            0
        }
        Ok(None) => 0,
        Err((code, line)) => {
            let _ = writeln!(err, "nv-stxctl: grant {verb}: {line}");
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
        Ok(g) => run(&g, &crate::remote::process_owns, out, err),
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}\n{USAGE}");
            EXIT_USAGE
        }
    }
}

/// S4.7: `s3 identity-mappings set|show|delete|list`, on this module's client.
pub(crate) mod identity;

/// S4.7 (WP-D3-07): `s3 folder-security put|get|delete`, on this module's client.
pub(crate) mod folder;

/// S2.19 plan slice 5: `s3 principal create`, `s3 lock …` and `s3 object legal-hold|retention …`, on this module's
/// client.
pub(crate) mod admin_b;
/// S2.19 slice 4: `s3 bucket list|create|delete` and the bucket's `policy`, `versioning`, `object-lock` and `limits`
/// verbs, on this module's client.
pub(crate) mod bucket;

#[cfg(test)]
pub(crate) mod tests;
