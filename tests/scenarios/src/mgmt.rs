//! The management-API transport of the `probes` (WP-D1-09 task 3) and of the scenario `mgmt` steps: an HTTPS/1.1
//! request (a `GET`, or any method with an optional JSON body and extra headers) over rustls on aws-lc-rs
//! (INV-WS-10), verifying the agent against the given CA only (`s3load::tls::client`: no dangerous verifier, no OS
//! store) and offering ALPN `http/1.1` (`s3load::tls::with_mgmt_alpn`; the agent refuses a ClientHello without it),
//! one request per connection (the agent serves one per connection, SEAM-17 §3.10), and
//! `Authorization: Bearer <session token>`.
//!
//! The session token is a [`Secret`]. It is read only from a file with no group or other access
//! ([`read_secret_file`]): never from argv or the environment, and it is never printed, logged or written. Its `Debug`
//! is redacted and it has no `Display`.

use crate::s3load::{http1, tls};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use std::fmt;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// The largest response body read.
pub const MAX_BODY: u64 = 1 << 20;

/// A verified TLS session with the management endpoint ([`HttpsClient::connect`]).
pub type Conn = tokio_rustls::client::TlsStream<TcpStream>;

/// The largest secret file read (a session token is far smaller).
pub const MAX_SECRET_FILE: u64 = 4096;

/// A secret held in memory only: the management session token.
///
/// It holds visible ASCII only (`0x21..=0x7E`), so it can never end an HTTP header. `Debug` prints
/// `Secret(<redacted>)`; there is no `Display` and no serialisation.
pub struct Secret(String);

impl Secret {
    /// Wraps `s`.
    ///
    /// # Errors
    /// An empty value, one longer than [`MAX_SECRET_FILE`], or a byte outside visible ASCII. The message never
    /// contains the value.
    pub fn new(s: String) -> Result<Self, String> {
        if s.is_empty() {
            return Err("the secret is empty".into());
        }
        if s.len() as u64 > MAX_SECRET_FILE {
            return Err(format!("the secret is longer than {MAX_SECRET_FILE} bytes"));
        }
        if !s.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Err("the secret holds a byte outside visible ASCII".into());
        }
        Ok(Secret(s))
    }

    /// The value, for the one place that must send it (the `Authorization` header).
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// Checks that `path` is a regular file (not a symlink) with no group or other access, and returns its open handle.
///
/// # Errors
/// A symlink, a non-regular file, a mode wider than 0600 (any group or other bit), a file larger than `max`, or a
/// file replaced between the check and the open.
pub fn open_private_file(path: &Path, max: u64) -> Result<std::fs::File, String> {
    let shown = path.display();
    let lm = std::fs::symlink_metadata(path).map_err(|e| format!("{shown}: {e}"))?;
    if lm.file_type().is_symlink() {
        return Err(format!(
            "{shown}: a symlink is refused; name the file itself"
        ));
    }
    if !lm.file_type().is_file() {
        return Err(format!("{shown}: not a regular file"));
    }
    let mode = lm.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(format!(
            "{shown}: mode {mode:04o} is refused; the file must be 0600 (no group or other access)"
        ));
    }
    if lm.len() > max {
        return Err(format!("{shown}: larger than {max} bytes"));
    }
    let f = std::fs::File::open(path).map_err(|e| format!("{shown}: {e}"))?;
    let m = f.metadata().map_err(|e| format!("{shown}: {e}"))?;
    if m.dev() != lm.dev() || m.ino() != lm.ino() || m.permissions().mode() & 0o077 != 0 {
        return Err(format!("{shown}: the file changed while it was opened"));
    }
    Ok(f)
}

/// Reads a secret from a 0600 file ([`open_private_file`]); one trailing newline (`\n` or `\r\n`) is dropped.
///
/// # Errors
/// Every refusal of [`open_private_file`] and of [`Secret::new`]. No message contains the file's content.
pub fn read_secret_file(path: &Path) -> Result<Secret, String> {
    let f = open_private_file(path, MAX_SECRET_FILE)?;
    let mut s = String::new();
    f.take(MAX_SECRET_FILE + 1)
        .read_to_string(&mut s)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if s.ends_with('\n') {
        s.pop();
        if s.ends_with('\r') {
            s.pop();
        }
    }
    Secret::new(s).map_err(|e| format!("{}: {e}", path.display()))
}

/// A management endpoint: `https://<host>[:<port>]`, nothing after the authority but an optional `/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    host: String,
    port: u16,
}

impl Endpoint {
    /// Parses `url`. Only `https` is accepted; the port defaults to 443.
    ///
    /// # Errors
    /// Another scheme, a path, query or user part, an empty or malformed host, or a bad port.
    pub fn parse(url: &str) -> Result<Self, String> {
        let rest = url
            .strip_prefix("https://")
            .ok_or_else(|| format!("{url}: only https:// endpoints are accepted"))?;
        let auth = rest.strip_suffix('/').unwrap_or(rest);
        if auth.is_empty() || auth.contains(['/', '?', '#', '@']) {
            return Err(format!("{url}: give only https://<host>[:<port>]"));
        }
        let (host, port) = if let Some(v6) = auth.strip_prefix('[') {
            let (h, after) = v6
                .split_once(']')
                .ok_or_else(|| format!("{url}: unclosed IPv6 literal"))?;
            if h.parse::<std::net::Ipv6Addr>().is_err() {
                return Err(format!("{url}: not an IPv6 address"));
            }
            match after {
                "" => (h, None),
                p => (
                    h,
                    Some(
                        p.strip_prefix(':')
                            .ok_or_else(|| format!("{url}: bad port"))?,
                    ),
                ),
            }
        } else {
            match auth.split_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (auth, None),
            }
        };
        let host_ok = !host.is_empty()
            && (host.contains(':')
                || host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-'));
        if !host_ok {
            return Err(format!("{url}: bad host"));
        }
        let port = match port {
            None => 443,
            Some(p) => p
                .parse::<u16>()
                .ok()
                .filter(|p| *p != 0)
                .ok_or_else(|| format!("{url}: bad port"))?,
        };
        Ok(Endpoint {
            host: host.to_owned(),
            port,
        })
    }

    /// The `Host` header value.
    pub fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// One response: status and body (at most [`MAX_BODY`] bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// HTTP status.
    pub status: u16,
    /// The body.
    pub body: Vec<u8>,
}

/// A management-API client for one endpoint and one session token.
pub struct HttpsClient {
    endpoint: Endpoint,
    tls: Arc<ClientConfig>,
    token: Secret,
}

impl fmt::Debug for HttpsClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpsClient")
            .field("endpoint", &self.endpoint)
            .field("token", &self.token)
            .finish_non_exhaustive()
    }
}

impl HttpsClient {
    /// A client trusting exactly the TLS config's roots. It connects with a copy of `tls` that offers ALPN
    /// `http/1.1` ([`tls::with_mgmt_alpn`]): the agent's management listener refuses a ClientHello without a
    /// management ALPN token (alert `access_denied`, SEAM-12 INV-NET-38). The caller's config, which the S3 steps of a
    /// scenario share, is not changed.
    pub fn new(endpoint: Endpoint, tls: Arc<ClientConfig>, token: Secret) -> Self {
        HttpsClient {
            endpoint,
            tls: tls::with_mgmt_alpn(&tls),
            token,
        }
    }

    /// A client trusting exactly the CA certificates in the PEM file `ca`.
    ///
    /// # Errors
    /// An unreadable PEM file or one with no certificate.
    pub fn from_ca_file(endpoint: Endpoint, ca: &Path, token: Secret) -> Result<Self, String> {
        let tls = tls::mgmt_client(tls::certs_pem(ca)?)?;
        Ok(Self::new(endpoint, tls, token))
    }

    /// Sends one `GET path` and reads its response. Bounded only by the caller: per SEAM-01 §3.20 every probe wraps
    /// it in its own timeout.
    ///
    /// # Errors
    /// A bad path, a connect, TLS or I/O failure, or a response that is not HTTP/1.x within the bounds. No message
    /// contains the token.
    pub async fn get(&self, path: &str) -> Result<Response, String> {
        self.request("GET", path, &[], None).await
    }

    /// [`Self::connect`] then [`Self::send`]: one request on its own connection, bounded only by the caller.
    ///
    /// # Errors
    /// Those of [`Self::connect`] and [`Self::send`].
    pub async fn request(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        json_body: Option<&[u8]>,
    ) -> Result<Response, String> {
        let s = self.connect().await?;
        self.send(s, method, path, headers, json_body).await
    }

    /// Opens a TCP connection to the endpoint and a TLS session that verifies it against the configured roots.
    ///
    /// # Errors
    /// A bad host name, a connect failure or a failed TLS handshake.
    pub async fn connect(&self) -> Result<Conn, String> {
        let name = ServerName::try_from(self.endpoint.host.clone())
            .map_err(|e| format!("{}: {e}", self.endpoint.host))?;
        let tcp = TcpStream::connect((self.endpoint.host.as_str(), self.endpoint.port))
            .await
            .map_err(|e| format!("connect {}: {e}", self.endpoint.authority()))?;
        TlsConnector::from(self.tls.clone())
            .connect(name, tcp)
            .await
            .map_err(|e| format!("TLS {}: {e}", self.endpoint.authority()))
    }

    /// Sends one request on `s` (from [`Self::connect`]) with the bearer token, the extra `headers` and, when given,
    /// `json_body` as `application/json`, and reads its response. A `POST`, `PUT` or `PATCH` without a body sends
    /// `Content-Length: 0`.
    ///
    /// # Errors
    /// A bad method, path or header, an I/O failure, or a response that is not HTTP/1.x within the bounds. No message
    /// contains the token.
    pub async fn send(
        &self,
        mut s: Conn,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        json_body: Option<&[u8]>,
    ) -> Result<Response, String> {
        if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(format!("bad method {method:?}"));
        }
        if !path.starts_with('/') || !path.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Err(format!("bad path {path:?}"));
        }
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nAuthorization: Bearer {}\r\n\
             User-Agent: nv-stx-scenarios\r\nConnection: close\r\n",
            self.endpoint.authority(),
            self.token.expose()
        );
        for (k, v) in headers {
            // a header can never end the head early or smuggle another one
            if k.is_empty()
                || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                || !v.bytes().all(|b| (0x20..=0x7e).contains(&b))
            {
                return Err(format!("bad header {k:?}"));
            }
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        match json_body {
            Some(b) => head.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                b.len()
            )),
            None if matches!(method, "POST" | "PUT" | "PATCH") => {
                head.push_str("Content-Length: 0\r\n");
            }
            None => {}
        }
        head.push_str("\r\n");
        s.write_all(head.as_bytes())
            .await
            .map_err(|e| format!("write: {e}"))?;
        drop(head);
        if let Some(b) = json_body {
            s.write_all(b).await.map_err(|e| format!("write: {e}"))?;
        }
        s.flush().await.map_err(|e| format!("write: {e}"))?;
        let mut r = BufReader::new(s);
        let raw = http1::read_head(&mut r)
            .await
            .map_err(|e| format!("read: {e}"))?
            .ok_or("the server closed the connection before answering")?;
        let h = http1::parse_response(&raw).map_err(|e| format!("response: {e}"))?;
        let no_body = h.status < 200 || h.status == 204 || h.status == 304;
        let framing = http1::framing(&h.headers, no_body).map_err(|e| format!("response: {e}"))?;
        let mut out = Vec::new();
        http1::read_body(&mut r, framing, MAX_BODY, |c| out.extend_from_slice(c))
            .await
            .map_err(|e| format!("response body: {e}"))?;
        Ok(Response {
            status: h.status,
            body: out,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    fn scratch(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("nvstx-scn-mgmt-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn write_mode(path: &Path, bytes: &[u8], mode: u32) {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(path)
            .unwrap();
        f.write_all(bytes).unwrap();
        // the umask may have narrowed the create mode; set it exactly
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    // Deny: a token file readable by group or others is refused, and the refusal never shows the token.
    #[test]
    fn a_0644_token_file_is_refused() {
        let d = scratch("t644");
        let p = d.join("token");
        write_mode(&p, b"nvx1a_TOPSECRETTOKEN\n", 0o644);
        let e = read_secret_file(&p).unwrap_err();
        assert!(e.contains("0644") && e.contains("0600"), "{e}");
        assert!(!e.contains("TOPSECRET"), "{e}");
        for m in [0o640, 0o604, 0o660, 0o700 | 0o004] {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(m)).unwrap();
            assert!(read_secret_file(&p).is_err(), "mode {m:o} accepted");
        }
    }

    // Allow: the same token in a 0600 (or 0400) file is read, with its newline dropped.
    #[test]
    fn a_0600_token_file_is_read() {
        let d = scratch("t600");
        let p = d.join("token");
        write_mode(&p, b"nvx1a_TOPSECRETTOKEN\r\n", 0o600);
        assert_eq!(
            read_secret_file(&p).unwrap().expose(),
            "nvx1a_TOPSECRETTOKEN"
        );
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert_eq!(
            read_secret_file(&p).unwrap().expose(),
            "nvx1a_TOPSECRETTOKEN"
        );
    }

    #[test]
    fn a_symlinked_empty_or_header_breaking_token_is_refused() {
        let d = scratch("tbad");
        let real = d.join("real");
        write_mode(&real, b"nvx1a_TOKEN", 0o600);
        let link = d.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(read_secret_file(&link).unwrap_err().contains("symlink"));
        let empty = d.join("empty");
        write_mode(&empty, b"\n", 0o600);
        assert!(read_secret_file(&empty).is_err());
        let crlf = d.join("crlf");
        write_mode(&crlf, b"nvx1a_A\r\nX-Injected: 1", 0o600);
        let e = read_secret_file(&crlf).unwrap_err();
        assert!(!e.contains("Injected"), "{e}");
        assert!(read_secret_file(&d.join("absent")).is_err());
    }

    #[test]
    fn a_secret_never_formats() {
        let s = Secret::new("nvx1a_TOPSECRETTOKEN".into()).unwrap();
        assert_eq!(format!("{s:?}"), "Secret(<redacted>)");
        // a config is needed only to build the value; an empty root store will do
        let cfg = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
        let c = HttpsClient::new(
            Endpoint::parse("https://127.0.0.1:7443").unwrap(),
            Arc::new(cfg),
            s,
        );
        assert!(!format!("{c:?}").contains("TOPSECRET"));
    }

    #[test]
    fn endpoints_parse_https_only() {
        let e = Endpoint::parse("https://192.168.98.2:7443/").unwrap();
        assert_eq!(e.authority(), "192.168.98.2:7443");
        assert_eq!(
            Endpoint::parse("https://card").unwrap().authority(),
            "card:443"
        );
        assert_eq!(
            Endpoint::parse("https://[::1]:8443").unwrap().authority(),
            "[::1]:8443"
        );
        for bad in [
            "http://card:7443",
            "https://card:7443/v1",
            "https://u@card",
            "https://card:0",
            "https://card:x",
            "https://",
            "https://ca rd",
            "https://[nope]:1",
        ] {
            assert!(Endpoint::parse(bad).is_err(), "{bad} accepted");
        }
    }
}
