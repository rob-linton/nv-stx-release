//! Client-side AWS Signature Version 4 for the D36 raw-S3 throughput driver
//! (`PLANS/implementation/notes/D36-sigv4-client-signer.md`).
//!
//! A test-tooling signer, deliberately independent of the server-side verifier (nv-stx-auth / CP-021, WP-D0-17): it
//! is that code's oracle, so it shares nothing with it. It is checked against AWS's own vectors only: the
//! aws-c-auth v4 signing test suite (vendored under `tests/scenarios/fixtures/sigv4/`) and the S3 chunked-upload
//! example. Crypto is aws-lc-rs HMAC-SHA256 and SHA-256 only (SEAM-01 INV-WS-10).
//!
//! S3 path rule (SEAM-07 §3.6, "never normalise keys"): the canonical URI is the request path, given decoded, with
//! every byte outside the RFC 3986 unreserved set and `/` percent-encoded once, and no dot-segment or slash
//! normalisation. [`UriMode::Normalized`] adds the generic services' dot-segment and duplicate-slash removal, which
//! the AWS suite's `normalize: true` cases use.

use aws_lc_rs::{digest, hmac};
use std::fmt;
use std::path::Path;

/// `x-amz-content-sha256` value of an unsigned payload.
pub const UNSIGNED_PAYLOAD: &str = "UNSIGNED-PAYLOAD";
/// `x-amz-content-sha256` value of an aws-chunked upload whose chunks are signed.
pub const STREAMING_PAYLOAD: &str = "STREAMING-AWS4-HMAC-SHA256-PAYLOAD";
const ALGORITHM: &str = "AWS4-HMAC-SHA256";
const CHUNK_ALGORITHM: &str = "AWS4-HMAC-SHA256-PAYLOAD";

/// An access key pair. The secret never appears in `Debug`, and is read only from a 0600 file ([`Self::from_file`]).
#[derive(Clone)]
pub struct Credentials {
    pub access_key_id: String,
    secret_access_key: String,
    /// A session token, sent as `x-amz-security-token` (signed).
    pub session_token: Option<String>,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"<redacted>")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// Why credentials could not be loaded.
#[derive(Debug, PartialEq, Eq)]
pub enum CredentialsError {
    Io(String),
    /// The file is readable by its group or others (mode wider than 0600).
    ModeTooWide(u32),
    Malformed(&'static str),
}

impl fmt::Display for CredentialsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "credentials file: {e}"),
            Self::ModeTooWide(m) => write!(f, "credentials file mode {m:o} is wider than 0600"),
            Self::Malformed(m) => write!(f, "credentials file: {m}"),
        }
    }
}

impl std::error::Error for CredentialsError {}

impl Credentials {
    /// Credentials from values the caller already holds (tests, or a driver that read them itself).
    pub fn new(access_key_id: &str, secret_access_key: &str) -> Self {
        Self {
            access_key_id: access_key_id.to_owned(),
            secret_access_key: secret_access_key.to_owned(),
            session_token: None,
        }
    }

    /// Reads `access_key_id=…` and `secret_access_key=…` lines (optionally `session_token=…`) from a file that only its
    /// owner can read: a mode wider than 0600 is refused before the file is opened (D36 bed plan, secret hygiene).
    pub fn from_file(path: &Path) -> Result<Self, CredentialsError> {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(path).map_err(|e| CredentialsError::Io(e.to_string()))?;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(CredentialsError::ModeTooWide(mode));
        }
        let text =
            std::fs::read_to_string(path).map_err(|e| CredentialsError::Io(e.to_string()))?;
        let (mut id, mut secret, mut token) = (None, None, None);
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
            match line.split_once('=') {
                Some(("access_key_id", v)) => id = Some(v.trim().to_owned()),
                Some(("secret_access_key", v)) => secret = Some(v.trim().to_owned()),
                Some(("session_token", v)) => token = Some(v.trim().to_owned()),
                _ => return Err(CredentialsError::Malformed("unknown or malformed line")),
            }
        }
        Ok(Self {
            access_key_id: id.ok_or(CredentialsError::Malformed("no access_key_id"))?,
            secret_access_key: secret.ok_or(CredentialsError::Malformed("no secret_access_key"))?,
            session_token: token,
        })
    }
}

/// How the canonical URI is formed from the (decoded) request path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UriMode {
    /// S3: encode once, never normalise (SEAM-07 §3.6).
    S3,
    /// Generic AWS services: remove dot segments and duplicate slashes, then encode once.
    Normalized,
}

/// What `x-amz-content-sha256` and the canonical request's payload line say.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Payload {
    /// `UNSIGNED-PAYLOAD`: the body is not covered by the signature.
    Unsigned,
    /// A signed payload whose lowercase-hex SHA-256 the caller computed (for example with [`PayloadHasher`]).
    Sha256Hex(String),
    /// The seed of an aws-chunked upload (`STREAMING-AWS4-HMAC-SHA256-PAYLOAD`); chunks are signed by [`ChunkSigner`].
    Streaming,
}

impl Payload {
    fn line(&self) -> &str {
        match self {
            Self::Unsigned => UNSIGNED_PAYLOAD,
            Self::Sha256Hex(h) => h,
            Self::Streaming => STREAMING_PAYLOAD,
        }
    }
}

/// Signing parameters.
#[derive(Clone, Debug)]
pub struct SigningParams<'a> {
    pub region: &'a str,
    pub service: &'a str,
    /// `YYYYMMDDTHHMMSSZ` (UTC).
    pub amz_date: &'a str,
    pub uri_mode: UriMode,
    /// Add and sign `x-amz-content-sha256` (always on for S3; the generic suite's `sign_body`).
    pub content_sha256_header: bool,
    /// Leave a session token out of the signature and add it afterwards (the suite's `omit_session_token`).
    pub omit_session_token: bool,
}

/// A request to sign. `path` is the decoded path (an S3 key is never pre-encoded); `query` is the query string as sent
/// on the wire (`a=1&b=%20`), or empty.
pub struct Request<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    /// Header names and values as the client sends them; `host` must be among them.
    pub headers: &'a [(String, String)],
    pub payload: Payload,
}

/// The signing result: every intermediate value, so a driver can log the canonical request on a mismatch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    pub canonical_request: String,
    pub string_to_sign: String,
    /// Lowercase hex.
    pub signature: String,
    /// The `Authorization` header value.
    pub authorization_header: String,
    /// Headers to send in addition to the request's own (`x-amz-date`, `x-amz-content-sha256`, the token).
    pub added_headers: Vec<(String, String)>,
    scope: String,
    amz_date: String,
    signing_key: Vec<u8>,
}

/// Why a request cannot be signed.
#[derive(Debug, PartialEq, Eq)]
pub enum SignError {
    /// `amz_date` is not `YYYYMMDDTHHMMSSZ`.
    BadDate,
    /// No `host` header.
    NoHost,
}

impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadDate => write!(f, "amz_date must be YYYYMMDDTHHMMSSZ"),
            Self::NoHost => write!(f, "a signed request needs a host header"),
        }
    }
}

impl std::error::Error for SignError {}

/// Lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from(H[usize::from(b >> 4)]));
        s.push(char::from(H[usize::from(b & 0x0f)]));
    }
    s
}

/// Lowercase-hex SHA-256 of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    hex(digest::digest(&digest::SHA256, data).as_ref())
}

/// Incremental SHA-256 of a payload, so the driver can hash while it generates and time the hash on its own.
pub struct PayloadHasher(digest::Context);

impl Default for PayloadHasher {
    fn default() -> Self {
        Self(digest::Context::new(&digest::SHA256))
    }
}

impl PayloadHasher {
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
    /// The signed-payload value: lowercase hex.
    pub fn finish(self) -> Payload {
        Payload::Sha256Hex(hex(self.0.finish().as_ref()))
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data)
        .as_ref()
        .to_vec()
}

/// RFC 3986 percent-encoding of every byte outside the unreserved set; `/` kept when `keep_slash`.
fn uri_encode(s: &str, keep_slash: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~')
            || (keep_slash && b == b'/')
        {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Percent-decoding of a query component (`+` is a literal plus, as in SigV4; an invalid escape is kept as is).
fn uri_decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        let hexval = |x: u8| {
            char::from(x)
                .to_digit(16)
                .and_then(|d| u8::try_from(d).ok())
        };
        if c == b'%'
            && let (Some(h), Some(l)) = (
                b.get(i + 1).copied().and_then(hexval),
                b.get(i + 2).copied().and_then(hexval),
            )
        {
            out.push(h << 4 | l);
            i += 3;
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

/// Dot-segment and duplicate-slash removal (generic services only; S3 never normalises).
fn normalize_path(path: &str) -> String {
    let mut segs: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segs.pop();
            }
            s => segs.push(s),
        }
    }
    let mut out = format!("/{}", segs.join("/"));
    if path.ends_with('/') && !segs.is_empty() {
        out.push('/');
    }
    out
}

fn canonical_uri(path: &str, mode: UriMode) -> String {
    let p = if path.is_empty() { "/" } else { path };
    match mode {
        // SEAM-07 INV-S3-02: the original path, never normalised
        UriMode::S3 => uri_encode(p, true),
        UriMode::Normalized => uri_encode(&normalize_path(p), true),
    }
}

fn canonical_query(query: &str) -> String {
    let mut pairs: Vec<(String, String)> = query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            let enc = |x: &str| uri_encode(&String::from_utf8_lossy(&uri_decode(x)), false);
            (enc(k), enc(v))
        })
        .collect();
    pairs.sort();
    pairs
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Trims and collapses inner runs of whitespace (including folded continuation lines) to one space.
fn header_value(v: &str) -> String {
    v.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Signs a request (header-based Authorization).
pub fn sign(
    req: &Request<'_>,
    p: &SigningParams<'_>,
    creds: &Credentials,
) -> Result<Signed, SignError> {
    let d = p.amz_date.as_bytes();
    let date_ok = d.len() == 16
        && d.get(8) == Some(&b'T')
        && d.get(15) == Some(&b'Z')
        && d.iter()
            .enumerate()
            .all(|(i, c)| i == 8 || i == 15 || c.is_ascii_digit());
    if !date_ok {
        return Err(SignError::BadDate);
    }
    let date = p.amz_date.get(..8).ok_or(SignError::BadDate)?;
    let mut added = vec![("x-amz-date".to_owned(), p.amz_date.to_owned())];
    if p.content_sha256_header {
        added.push((
            "x-amz-content-sha256".to_owned(),
            req.payload.line().to_owned(),
        ));
    }
    let mut unsigned_extra = Vec::new();
    if let Some(t) = &creds.session_token {
        let h = ("x-amz-security-token".to_owned(), t.clone());
        if p.omit_session_token {
            unsigned_extra.push(h);
        } else {
            added.push(h);
        }
    }
    // canonical headers: lower-case names, sorted; repeated names joined with ',' in order of appearance
    let mut map: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    for (k, v) in req.headers.iter().chain(added.iter()) {
        map.entry(k.to_ascii_lowercase())
            .or_default()
            .push(header_value(v));
    }
    if !map.contains_key("host") {
        return Err(SignError::NoHost);
    }
    let canonical_headers: String = map
        .iter()
        .map(|(k, vs)| format!("{k}:{}\n", vs.join(",")))
        .collect();
    let signed_headers = map.keys().cloned().collect::<Vec<_>>().join(";");
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        req.method,
        canonical_uri(req.path, p.uri_mode),
        canonical_query(req.query),
        canonical_headers,
        signed_headers,
        req.payload.line()
    );
    let scope = format!("{date}/{}/{}/aws4_request", p.region, p.service);
    let string_to_sign = format!(
        "{ALGORITHM}\n{}\n{scope}\n{}",
        p.amz_date,
        sha256_hex(canonical_request.as_bytes())
    );
    let k_date = hmac_sha256(
        format!("AWS4{}", creds.secret_access_key).as_bytes(),
        date.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, p.region.as_bytes());
    let k_service = hmac_sha256(&k_region, p.service.as_bytes());
    let signing_key = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex(&hmac_sha256(&signing_key, string_to_sign.as_bytes()));
    let authorization_header = format!(
        "{ALGORITHM} Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        creds.access_key_id
    );
    added.extend(unsigned_extra);
    Ok(Signed {
        canonical_request,
        string_to_sign,
        signature,
        authorization_header,
        added_headers: added,
        scope,
        amz_date: p.amz_date.to_owned(),
        signing_key,
    })
}

/// Signs the chunks of an aws-chunked upload, each chained to the previous signature (the seed's first).
pub struct ChunkSigner {
    previous: String,
    scope: String,
    amz_date: String,
    signing_key: Vec<u8>,
}

impl ChunkSigner {
    /// From the seed request's signing result (signed with [`Payload::Streaming`]).
    pub fn new(seed: &Signed) -> Self {
        Self {
            previous: seed.signature.clone(),
            scope: seed.scope.clone(),
            amz_date: seed.amz_date.clone(),
            signing_key: seed.signing_key.clone(),
        }
    }

    /// The signature of the next chunk (`data` empty for the final chunk).
    pub fn sign_chunk(&mut self, data: &[u8]) -> String {
        let sts = format!(
            "{CHUNK_ALGORITHM}\n{}\n{}\n{}\n{}\n{}",
            self.amz_date,
            self.scope,
            self.previous,
            sha256_hex(b""),
            sha256_hex(data)
        );
        let sig = hex(&hmac_sha256(&self.signing_key, sts.as_bytes()));
        self.previous.clone_from(&sig);
        sig
    }

    /// The aws-chunked frame header of the next chunk, `<hex len>;chunk-signature=<sig>\r\n`; the caller sends `data`
    /// and `\r\n` after it.
    pub fn frame_header(&mut self, data: &[u8]) -> String {
        let sig = self.sign_chunk(data);
        format!("{:x};chunk-signature={sig}\r\n", data.len())
    }
}

/// SigV4 query authentication for S3 (a presigned URL; AWS S3 "Authenticating Requests: Using Query Parameters"): the
/// query string to send, `X-Amz-Signature` last, signing `host` only with `UNSIGNED-PAYLOAD` and no `Authorization`.
/// `path` is decoded, as [`Request::path`]; `host` is the `Host` header the request carries. S5.11: the scenario
/// driver's `presigned` steps (SEAM-07 §3.6.1 answers them 501 before DEV-1).
///
/// # Errors
/// [`SignError::BadDate`] for an `amz_date` that is not `YYYYMMDDTHHMMSSZ`.
pub fn presign(
    method: &str,
    path: &str,
    host: &str,
    region: &str,
    amz_date: &str,
    expires_s: u32,
    creds: &Credentials,
) -> Result<String, SignError> {
    let d = amz_date.as_bytes();
    let date_ok = d.len() == 16
        && d.get(8) == Some(&b'T')
        && d.get(15) == Some(&b'Z')
        && d.iter()
            .enumerate()
            .all(|(i, c)| i == 8 || i == 15 || c.is_ascii_digit());
    let date = amz_date
        .get(..8)
        .filter(|_| date_ok)
        .ok_or(SignError::BadDate)?;
    let scope = format!("{date}/{region}/s3/aws4_request");
    let query = canonical_query(&format!(
        "X-Amz-Algorithm={ALGORITHM}&X-Amz-Credential={}&X-Amz-Date={amz_date}&X-Amz-Expires={expires_s}\
         &X-Amz-SignedHeaders=host",
        uri_encode(&format!("{}/{scope}", creds.access_key_id), false)
    ));
    let canonical_request = format!(
        "{method}\n{}\n{query}\nhost:{}\n\nhost\n{UNSIGNED_PAYLOAD}",
        canonical_uri(path, UriMode::S3),
        header_value(host)
    );
    let string_to_sign = format!(
        "{ALGORITHM}\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );
    let k_date = hmac_sha256(
        format!("AWS4{}", creds.secret_access_key).as_bytes(),
        date.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let signing_key = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex(&hmac_sha256(&signing_key, string_to_sign.as_bytes()));
    Ok(format!("{query}&X-Amz-Signature={signature}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// The presigned GET example of the AWS S3 documentation ("Authenticating Requests: Using Query Parameters",
    /// example `GET https://examplebucket.s3.amazonaws.com/test.txt`, 24 May 2013, 86400 s, AWS's published example
    /// credentials): the independent oracle of [`presign`]. DENY: another secret, date or host gives another signature.
    #[test]
    fn s511_presign_matches_the_aws_s3_documentation_example() {
        let creds = Credentials::new(
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        );
        let host = "examplebucket.s3.amazonaws.com";
        let q = presign(
            "GET",
            "/test.txt",
            host,
            "us-east-1",
            "20130524T000000Z",
            86400,
            &creds,
        )
        .unwrap();
        assert_eq!(
            q,
            "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2F\
             aws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-Signature=\
             aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
        );
        let other = Credentials::new("AKIAIOSFODNN7EXAMPLE", "another-secret");
        for (h, d, c) in [
            (host, "20130524T000000Z", &other),
            (host, "20130525T000000Z", &creds),
            ("other.s3.amazonaws.com", "20130524T000000Z", &creds),
        ] {
            let q2 = presign("GET", "/test.txt", h, "us-east-1", d, 86400, c).unwrap();
            assert_ne!(
                q2.rsplit_once('=').unwrap().1,
                q.rsplit_once('=').unwrap().1
            );
        }
        assert_eq!(
            presign("GET", "/t", host, "us-east-1", "2013-05-24", 1, &creds),
            Err(SignError::BadDate)
        );
    }

    fn suite_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/sigv4/aws-signing-test-suite/v4")
    }

    /// `2015-08-30T12:36:00Z` -> `20150830T123600Z`.
    fn amz(ts: &str) -> String {
        ts.chars().filter(|c| c.is_ascii_alphanumeric()).collect()
    }

    struct Case {
        method: String,
        path: String,
        query: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    /// The suite's `request.txt`: a request line (the path may contain spaces), headers (continuation lines start
    /// with whitespace), a blank line and the body.
    fn parse_request(text: &str) -> Case {
        let (head, body) = text.split_once("\n\n").unwrap_or((text, ""));
        let mut lines = head.lines();
        let first = lines.next().unwrap();
        let (method, rest) = first.split_once(' ').unwrap();
        let target = rest.strip_suffix(" HTTP/1.1").unwrap();
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let mut headers: Vec<(String, String)> = Vec::new();
        for l in lines {
            if l.starts_with(' ') || l.starts_with('\t') {
                let last = headers.last_mut().unwrap();
                last.1.push(' ');
                last.1.push_str(l.trim());
            } else {
                let (k, v) = l.split_once(':').unwrap();
                headers.push((k.to_owned(), v.to_owned()));
            }
        }
        Case {
            method: method.to_owned(),
            path: path.to_owned(),
            query: query.to_owned(),
            headers,
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn v1_aws_signing_test_suite() {
        let mut ran = 0;
        let mut names: Vec<_> = std::fs::read_dir(suite_dir())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        for name in &names {
            let dir = suite_dir().join(name);
            let ctx: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(dir.join("context.json")).unwrap())
                    .unwrap();
            let case = parse_request(&std::fs::read_to_string(dir.join("request.txt")).unwrap());
            let c = &ctx["credentials"];
            let mut creds = Credentials::new(
                c["access_key_id"].as_str().unwrap(),
                c["secret_access_key"].as_str().unwrap(),
            );
            creds.session_token = c["token"].as_str().map(str::to_owned);
            let date = amz(ctx["timestamp"].as_str().unwrap());
            let params = SigningParams {
                region: ctx["region"].as_str().unwrap(),
                service: ctx["service"].as_str().unwrap(),
                amz_date: &date,
                uri_mode: if ctx["normalize"].as_bool().unwrap() {
                    UriMode::Normalized
                } else {
                    UriMode::S3
                },
                content_sha256_header: ctx["sign_body"].as_bool().unwrap_or(false),
                omit_session_token: ctx["omit_session_token"].as_bool().unwrap_or(false),
            };
            let req = Request {
                method: &case.method,
                path: &case.path,
                query: &case.query,
                headers: &case.headers,
                payload: Payload::Sha256Hex(sha256_hex(&case.body)),
            };
            let s = sign(&req, &params, &creds).unwrap();
            let want = |f: &str| std::fs::read_to_string(dir.join(f)).unwrap();
            assert_eq!(
                s.canonical_request,
                want("header-canonical-request.txt"),
                "{name}: canonical request"
            );
            assert_eq!(
                s.string_to_sign,
                want("header-string-to-sign.txt"),
                "{name}: string to sign"
            );
            assert_eq!(
                s.signature,
                want("header-signature.txt").trim(),
                "{name}: signature"
            );
            ran += 1;
        }
        // every vendored case ran; none is skipped
        assert_eq!(ran, 38, "{names:?}");
    }

    /// The S3 chunked-upload example (AWS S3 SigV4 streaming documentation), as the constants of aws-c-auth
    /// `tests/test_chunked_signing.c` at 3d29adcecf5c032131acee9f4125a636d2aaea6a: lines 35-39 (credentials, region,
    /// service, date), 40-100 (headers and path) and 443-453 (expected signatures).
    #[test]
    fn v2_s3_chunked_example() {
        // the access key ID never enters a signature (only the secret does), so a neutral ID stands in for the
        // example's; the secret is AWS's published example key (test_chunked_signing.c:36)
        let creds = Credentials::new("AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY");
        let h = |k: &str, v: &str| (k.to_owned(), v.to_owned());
        let headers = vec![
            h("host", "s3.amazonaws.com"),
            h("x-amz-storage-class", "REDUCED_REDUNDANCY"),
            h("Content-Encoding", "aws-chunked"),
            h("x-amz-decoded-content-length", "66560"),
            h("Content-Length", "66824"),
        ];
        let params = SigningParams {
            region: "us-east-1",
            service: "s3",
            amz_date: "20130524T000000Z",
            uri_mode: UriMode::S3,
            content_sha256_header: true,
            omit_session_token: false,
        };
        let req = Request {
            method: "PUT",
            path: "/examplebucket/chunkObject.txt",
            query: "",
            headers: &headers,
            payload: Payload::Streaming,
        };
        let seed = sign(&req, &params, &creds).unwrap();
        assert_eq!(
            seed.signature,
            "4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9"
        );
        let mut chunks = ChunkSigner::new(&seed);
        let first = vec![b'a'; 65536];
        assert_eq!(
            chunks.frame_header(&first),
            "10000;chunk-signature=ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648\r\n"
        );
        assert_eq!(
            chunks.sign_chunk(&[b'a'; 1024]),
            "0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497"
        );
        assert_eq!(
            chunks.sign_chunk(b""),
            "b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9"
        );
    }

    #[test]
    fn s3_uri_single_encoding() {
        // a key is encoded once and never normalised: `.`/`..`/`//` survive, `/` is kept
        assert_eq!(
            canonical_uri("/b/a b~c/./x//y/../z", UriMode::S3),
            "/b/a%20b~c/./x//y/../z"
        );
        assert_eq!(canonical_uri("/b/a%b", UriMode::S3), "/b/a%25b");
        assert_eq!(
            canonical_uri("/b/a b/./x//y/../z", UriMode::Normalized),
            "/b/a%20b/x/z"
        );
    }

    #[test]
    fn unsigned_and_signed_payload_headers() {
        let creds = Credentials::new("AKIDEXAMPLE", "secret");
        let headers = vec![("host".to_owned(), "b.s3.example".to_owned())];
        let params = SigningParams {
            region: "us-east-1",
            service: "s3",
            amz_date: "20261102T000000Z",
            uri_mode: UriMode::S3,
            content_sha256_header: true,
            omit_session_token: false,
        };
        let mut hasher = PayloadHasher::default();
        hasher.update(b"hello ");
        hasher.update(b"world");
        let signed_payload = hasher.finish();
        assert_eq!(
            signed_payload,
            Payload::Sha256Hex(sha256_hex(b"hello world"))
        );
        for (payload, want) in [
            (Payload::Unsigned, UNSIGNED_PAYLOAD.to_owned()),
            (signed_payload, sha256_hex(b"hello world")),
        ] {
            let req = Request {
                method: "PUT",
                path: "/k",
                query: "",
                headers: &headers,
                payload,
            };
            let s = sign(&req, &params, &creds).unwrap();
            assert!(s.canonical_request.ends_with(&format!("\n{want}")));
            assert!(
                s.added_headers
                    .contains(&("x-amz-content-sha256".to_owned(), want.clone()))
            );
            assert!(
                s.authorization_header
                    .contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date")
            );
        }
        // refusals: a malformed date, and no host header
        let req = Request {
            method: "GET",
            path: "/",
            query: "",
            headers: &[],
            payload: Payload::Unsigned,
        };
        assert_eq!(sign(&req, &params, &creds), Err(SignError::NoHost));
        let bad = SigningParams {
            amz_date: "2026-11-02",
            ..params
        };
        let req = Request {
            method: "GET",
            path: "/",
            query: "",
            headers: &headers,
            payload: Payload::Unsigned,
        };
        assert_eq!(sign(&req, &bad, &creds), Err(SignError::BadDate));
    }

    #[test]
    fn credentials_file_refuses_wide_mode() {
        use std::os::unix::fs::PermissionsExt;
        let p = std::env::temp_dir().join(format!("nvstx-sigv4-creds-{}", std::process::id()));
        std::fs::write(
            &p,
            "access_key_id=AKIDEXAMPLE\nsecret_access_key=s3cr3t-value\n",
        )
        .unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            Credentials::from_file(&p).unwrap_err(),
            CredentialsError::ModeTooWide(0o644)
        );
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        let c = Credentials::from_file(&p).unwrap();
        assert_eq!(c.access_key_id, "AKIDEXAMPLE");
        assert!(
            !format!("{c:?}").contains("s3cr3t"),
            "the secret never reaches Debug"
        );
        std::fs::remove_file(&p).unwrap();
    }
}
