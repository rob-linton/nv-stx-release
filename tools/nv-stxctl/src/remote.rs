//! The remote management client (WP-D0-05 PR-1; SEAM-17 §3.24.1 grammar, SEAM-13 §3.13 `mgmt-tls-v1`).
//!
//! `nv-stxctl --endpoint https://<host>[:<port>] --ca-file <mk.pem> [--token-file <path>] health show`
//!
//! - `--token-file` holds a session's access token (`nvx1a_...`), the one line a login printed. A token is a secret,
//!   so it is read only from a file of mode 0600 (SEAM-17 §3.24.1, INV-MGT-37), and never from argv. Without it the
//!   request carries no `Authorization` and gets the §3.8 401 (`GET /v1/health` needs a session, OD-MGT-27 (b)).
//!
//! - `--ca-file` is the node's `MK` certificate, the file the agent writes as `mgmt-ca.pem`. It names the
//!   `(NodeId, fingerprint)` pin (`MgmtPin::from_mk_certificate`), and the connection is verified only by SEAM-13's
//!   `mgmt_client_config(pin)`: chain shape, the pinned `MK`, the leaf under it. No OS trust store, no host name, no
//!   disabled verification.
//! - The node's identity is printed to stderr once the response arrived over the verified connection; the response
//!   body goes to stdout unchanged.
//! - Exit codes (SEAM-20 §3.26): 0 for a 2xx; a problem document exits by its kind and effect (`unauthenticated` is
//!   3); a refused handshake or a failed connection is 13 (`transport_failure`, nothing done); usage and an unreadable
//!   CA file are 2; an unrecognisable response is 1.

use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use nv_stx_errors::ErrorKind;
use nv_stx_errors::map::cli::exit_code;
use nv_stx_errors::map::problem::Problem;
use nv_stx_identity::cert::pem_certificates;
use nv_stx_identity::tls::mgmt::{MgmtPin, mgmt_client_config};
use nv_stx_mgmt_api::health::{HEALTH_PATH, RequestError, get_request};
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};

/// The usage line.
pub(crate) const USAGE: &str = "usage: nv-stxctl --endpoint https://<host>[:<port>] --ca-file <path> [--token-file <path>] health show";
/// Exit 2: usage or request invalid.
pub(crate) const EXIT_USAGE: u8 = 2;
/// Exit 1: internal or unexpected.
const EXIT_INTERNAL: u8 = 1;
/// Exit 13: transport failure with nothing done.
const EXIT_TRANSPORT: u8 = 13;
/// Connect, read and write deadline.
const IO_TIMEOUT: Duration = Duration::from_secs(10);
/// The response byte cap.
const MAX_RESPONSE: usize = 1 << 20;

/// One remote command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Remote {
    /// The endpoint host (a name or an IP literal, without brackets).
    pub(crate) host: String,
    /// The endpoint port.
    pub(crate) port: u16,
    /// The node's `MK` certificate.
    pub(crate) ca_file: PathBuf,
    /// The session's access token, in a 0600 file.
    pub(crate) token_file: Option<PathBuf>,
    /// The route.
    pub(crate) path: &'static str,
}

/// `https://host[:port][/]` into host and port (443 when absent). IPv6 literals are bracketed.
pub(crate) fn parse_endpoint(url: &str) -> Option<(String, u16)> {
    let rest = url.strip_prefix("https://")?;
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if rest.is_empty() || rest.contains(['/', '?', '#', '@']) {
        return None;
    }
    let (host, port) = if let Some(v6) = rest.strip_prefix('[') {
        let (h, after) = v6.split_once(']')?;
        let port = match after {
            "" => 443,
            p => p.strip_prefix(':')?.parse().ok()?,
        };
        (h, port)
    } else {
        match rest.rsplit_once(':') {
            Some((h, p)) => (h, p.parse().ok()?),
            None => (rest, 443),
        }
    };
    (!host.is_empty() && port != 0).then(|| (host.to_owned(), port))
}

/// Parses argv (without the program name).
///
/// # Errors
/// A usage message.
pub(crate) fn parse_argv(argv: &[&str]) -> Result<Remote, String> {
    let (mut endpoint, mut ca_file, mut token_file) = (None, None, None);
    let mut it = argv.iter();
    let mut words = Vec::new();
    while let Some(&a) = it.next() {
        let slot = match a {
            "--endpoint" => &mut endpoint,
            "--ca-file" => &mut ca_file,
            "--token-file" => &mut token_file,
            _ if a.starts_with("--") => return Err(format!("unknown option {a}")),
            _ => {
                words.push(a);
                continue;
            }
        };
        let v = it
            .next()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("{a} needs a value"))?;
        if slot.replace(*v).is_some() {
            return Err(format!("{a} given twice"));
        }
    }
    let path = match words.as_slice() {
        ["health", "show"] => HEALTH_PATH,
        _ => return Err("the only command so far is `health show`".to_owned()),
    };
    let endpoint = endpoint.ok_or("--endpoint is required")?;
    let (host, port) = parse_endpoint(endpoint)
        .ok_or_else(|| format!("--endpoint {endpoint} is not https://host[:port]"))?;
    let ca_file = PathBuf::from(ca_file.ok_or("--ca-file is required")?);
    Ok(Remote {
        host,
        port,
        ca_file,
        token_file: token_file.map(PathBuf::from),
        path,
    })
}

/// The pin the CA file names.
///
/// # Errors
/// A message naming the file.
pub(crate) fn load_pin(r: &Remote) -> Result<MgmtPin, String> {
    let shown = r.ca_file.display();
    let pem = std::fs::read(&r.ca_file).map_err(|e| format!("cannot read {shown}: {e}"))?;
    let certs =
        pem_certificates(&pem).map_err(|_| format!("{shown} is not a PEM certificate file"))?;
    let [mk] = certs.as_slice() else {
        return Err(format!(
            "{shown} must hold exactly one certificate, the node's MK"
        ));
    };
    MgmtPin::from_mk_certificate(mk)
        .map_err(|_| format!("{shown} is not a node MK certificate (CN mk.<node_id>)"))
}

/// The access token in `path`: the file must be a regular file of mode 0600 or stricter, holding one token line.
///
/// # Errors
/// A message naming the file, never its content.
pub(crate) fn load_token(path: &Path) -> Result<String, String> {
    use std::os::unix::fs::PermissionsExt;
    let shown = path.display();
    let meta = std::fs::symlink_metadata(path).map_err(|e| format!("cannot read {shown}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{shown} is not a regular file"));
    }
    // SEAM-17 INV-MGT-37: a secret comes from a TTY, a descriptor or a 0600 file, never one others can read
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "{shown} must have mode 0600 (no group or other access)"
        ));
    }
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {shown}: {e}"))?;
    let token = text.strip_suffix('\n').unwrap_or(&text);
    // one line of visible ASCII: nothing in it can end the Authorization header
    if token.is_empty() || !token.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(format!("{shown} must hold exactly one token line"));
    }
    Ok(token.to_owned())
}

/// Sends `GET path` over the pinned connection; returns the status and body.
fn fetch(r: &Remote, pin: MgmtPin, token: Option<&str>) -> Result<(u16, Vec<u8>), String> {
    let mut cfg = mgmt_client_config(pin).map_err(|e| e.to_string())?;
    // the agent serves HTTP/1.1 only so far
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let addr = (r.host.as_str(), r.port)
        .to_socket_addrs()
        .map_err(|e| format!("{}: {e}", r.host))?
        .next()
        .ok_or_else(|| format!("{}: no address", r.host))?;
    let tcp = TcpStream::connect_timeout(&addr, IO_TIMEOUT).map_err(|e| format!("{addr}: {e}"))?;
    tcp.set_read_timeout(Some(IO_TIMEOUT))
        .map_err(|e| e.to_string())?;
    tcp.set_write_timeout(Some(IO_TIMEOUT))
        .map_err(|e| e.to_string())?;
    let name = ServerName::try_from(r.host.clone()).map_err(|e| format!("{}: {e}", r.host))?;
    let conn = ClientConnection::new(Arc::new(cfg), name).map_err(|e| e.to_string())?;
    let mut tls = StreamOwned::new(conn, tcp);
    let host_header = if r.host.contains(':') {
        format!("[{}]:{}", r.host, r.port)
    } else {
        format!("{}:{}", r.host, r.port)
    };
    let agent = concat!("nv-stxctl/", env!("CARGO_PKG_VERSION"));
    let req = get_request(r.path, &host_header, token, agent).map_err(|e| match e {
        RequestError::Token => "the token file holds a byte that is not visible ASCII".to_owned(),
        RequestError::Host => format!("{host_header}: not a valid Host header"),
    })?;
    tls.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    tls.flush().map_err(|e| e.to_string())?;
    let mut resp = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match tls.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                resp.extend_from_slice(chunk.get(..n).unwrap_or_default());
                if resp.len() > MAX_RESPONSE {
                    return Err("response larger than 1 MiB".to_owned());
                }
            }
            // a peer that closes without close_notify after a complete Connection: close response
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && !resp.is_empty() => break,
            Err(e) => return Err(e.to_string()),
        }
    }
    let at = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("no complete HTTP response")?;
    let head = std::str::from_utf8(resp.get(..at).unwrap_or_default())
        .map_err(|_| "response head is not UTF-8")?;
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|_| head.starts_with("HTTP/1."))
        .ok_or("no HTTP status line")?;
    Ok((
        status,
        resp.get(at.saturating_add(4)..)
            .unwrap_or_default()
            .to_vec(),
    ))
}

/// The exit code of a non-2xx response: its problem's kind and effect, else 1.
pub(crate) fn problem_exit(body: &[u8]) -> u8 {
    let Ok(p) = serde_json::from_slice::<Problem>(body) else {
        return EXIT_INTERNAL;
    };
    (0u16..=255)
        .filter_map(ErrorKind::from_wire)
        .find(|k| k.public_code() == p.code)
        .and_then(|k| exit_code(k, p.effect))
        .unwrap_or(EXIT_INTERNAL)
}

/// Runs `r`.
pub(crate) fn run(r: &Remote, out: &mut impl Write, err: &mut impl Write) -> u8 {
    let pin = match load_pin(r) {
        Ok(p) => p,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return EXIT_USAGE;
        }
    };
    let token = match r.token_file.as_deref().map(load_token).transpose() {
        Ok(t) => t,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return EXIT_USAGE;
        }
    };
    match fetch(r, pin, token.as_deref()) {
        Ok((status, body)) => {
            let _ = writeln!(
                err,
                "node {} fingerprint {} (verified: mgmt-tls-v1, pinned by {})",
                pin.node_id.to_text(),
                pin.fingerprint.display(),
                r.ca_file.display()
            );
            let _ = out.write_all(&body);
            let _ = writeln!(out);
            if (200..300).contains(&status) {
                0
            } else {
                let _ = writeln!(err, "HTTP {status}");
                problem_exit(&body)
            }
        }
        Err(e) => {
            let _ = writeln!(
                err,
                "nv-stxctl: {}:{}: no verified connection: {e}",
                r.host, r.port
            );
            EXIT_TRANSPORT
        }
    }
}

#[cfg(test)]
mod tests;
