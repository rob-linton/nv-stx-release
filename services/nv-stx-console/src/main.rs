//! `nv-stx-console`: the nv-stx console service (SEAM-23; WP-D0-10 slice 1, the PDK console role).
//!
//! ```text
//! nv-stx-console init  --state-dir <dir> --admin <login>     # the password is the first line of stdin
//! nv-stx-console serve --state-dir <dir> --listen <addr:port> [--name <host>]
//! nv-stx-console --version
//! ```
//!
//! `--name` is the host cards reach the console by (their `console_url` host, a DNS name or an IP address; default
//! `localhost`): a SAN of the certificate, the `console_identity` and the origin of `verification_uri` (SEAM-23 §3.1,
//! §3.4.2).
//!
//! - `init` (interim local bootstrap of the first console administrator): creates the state directory (0700), the
//!   console's key store with its `console.api` TLS key, and the console store ([`store`]) with a new `ConsoleId`,
//!   the console realm and the first administrator, whose password (SEAM-14 §3.4 policy, never on argv) is read from
//!   stdin and kept only as its Argon2id verifier. An existing store is never overwritten.
//! - `serve`: opens the store, issues the interim self-signed `console.api` certificate over the stored key (SEAM-13
//!   `console-tls-v1`, [`nv_stx_identity::cert::issue_console_tls_cert`]), writes it as DER to
//!   `<state-dir>/console-tls.der` for clients to pin, and serves `console.api` over TLS 1.3 ([`api`]).
//!
//! Exit codes (sysexits): 0 done, 64 usage, 65 the password refused by policy, 70 internal, 73 the store exists,
//! 74 I/O, 78 the store or key store is missing or damaged.
#![forbid(unsafe_code)]

mod api;
mod store;

use std::io::{BufRead, Write};
use std::net::SocketAddr;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use nv_stx_auth::local::{CredentialState, LoginName, PasswordPolicy, SecretBytes};
use nv_stx_identity::cert::{IssueTime, MgmtSan, issue_console_tls_cert};
use nv_stx_identity::keystore::{FileKeyStore, KeyStoreError, ServiceKeyStore};
use nv_stx_identity::tls::mgmt::KeyStoreTlsKey;
use nv_stx_net::tls::{NodeCertSource, ServerIdentity, TlsPolicyId, server_config};
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{ConsoleId, CredentialId, PrincipalId, RealmId};
use rustls::sign::CertifiedKey;

use crate::store::{Admin, ConsoleStore, ConsoleStoreError, Identity, ROLE_PDK};

const EX_USAGE: u8 = 64;
const EX_DATAERR: u8 = 65;
const EX_SOFTWARE: u8 = 70;
const EX_CANTCREAT: u8 = 73;
const EX_IOERR: u8 = 74;
const EX_CONFIG: u8 = 78;

/// The key store's directory in the state directory.
const KEYS_DIR: &str = "keys";
/// The `console.api` TLS key's name in the key store.
const TLS_KEY: &str = "console-tls";
/// The DER certificate `serve` writes for clients to pin.
pub(crate) const TLS_CERT_FILE: &str = "console-tls.der";

const USAGE: &str = "usage: nv-stx-console init --state-dir <dir> --admin <login>  (password on stdin)\n       \
                     nv-stx-console serve --state-dir <dir> --listen <addr:port>\n       \
                     nv-stx-console --version";

/// A parsed command line.
#[derive(Debug, PartialEq, Eq)]
enum Command {
    Init {
        state_dir: PathBuf,
        admin: String,
    },
    Serve {
        state_dir: PathBuf,
        listen: SocketAddr,
        name: Option<String>,
    },
    Version,
}

fn parse(args: &[String]) -> Option<Command> {
    let flags = |rest: &[String]| -> Option<Vec<(String, String)>> {
        let mut out = Vec::new();
        let mut it = rest.iter();
        while let Some(k) = it.next() {
            let v = it.next()?;
            // each flag once
            if out.iter().any(|(n, _)| n == k) {
                return None;
            }
            out.push((k.clone(), v.clone()));
        }
        Some(out)
    };
    let get =
        |f: &[(String, String)], k: &str| f.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    match args.split_first() {
        Some((v, [])) if v == "--version" => Some(Command::Version),
        Some((c, rest)) if c == "init" => {
            let f = flags(rest)?;
            (f.len() == 2).then_some(())?;
            Some(Command::Init {
                state_dir: PathBuf::from(get(&f, "--state-dir")?),
                admin: get(&f, "--admin")?,
            })
        }
        Some((c, rest)) if c == "serve" => {
            let f = flags(rest)?;
            let name = get(&f, "--name");
            (f.len() == 2 + usize::from(name.is_some())).then_some(())?;
            Some(Command::Serve {
                state_dir: PathBuf::from(get(&f, "--state-dir")?),
                listen: get(&f, "--listen")?.parse().ok()?,
                name,
            })
        }
        _ => None,
    }
}

/// Why `init` or `serve` failed, with its exit code.
#[derive(Debug)]
pub(crate) struct Failure(u8, String);

fn store_failure(e: &ConsoleStoreError) -> Failure {
    let code = match e {
        ConsoleStoreError::Exists => EX_CANTCREAT,
        ConsoleStoreError::Io(io) if io.kind() == std::io::ErrorKind::NotFound => EX_CONFIG,
        ConsoleStoreError::Io(_) => EX_IOERR,
        ConsoleStoreError::Damaged(_) => EX_CONFIG,
        ConsoleStoreError::Encode => EX_SOFTWARE,
    };
    Failure(code, e.to_string())
}

fn key_failure(e: &KeyStoreError) -> Failure {
    Failure(EX_CONFIG, format!("console key store: {e}"))
}

/// `init`: the state directory, the key store with the TLS key, and the store with the first administrator.
pub(crate) fn init(
    state_dir: &Path,
    admin: &str,
    password: &[u8],
    policy: PasswordPolicy,
) -> Result<(ConsoleId, PrincipalId), Failure> {
    let login = LoginName::new(admin)
        .map_err(|_| Failure(EX_USAGE, "invalid --admin login name".into()))?;
    // the SEAM-14 §3.4 policy's length bounds; the value is never echoed
    let secret = SecretBytes::new_password(password).map_err(|_| {
        Failure(
            EX_DATAERR,
            "the password must be 15-256 bytes of UTF-8".into(),
        )
    })?;
    let verifier = policy
        .hash(&secret)
        .map_err(|_| Failure(EX_SOFTWARE, "the password could not be hashed".into()))?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(state_dir)
        .map_err(|e| Failure(EX_IOERR, format!("state directory: {}", e.kind())))?;
    // never over an existing console: checked before the key store is created
    if state_dir.join(store::JOURNAL_FILE).exists() {
        return Err(store_failure(&ConsoleStoreError::Exists));
    }
    let keys = FileKeyStore::create(state_dir.join(KEYS_DIR)).map_err(|e| key_failure(&e))?;
    keys.generate(TLS_KEY).map_err(|e| key_failure(&e))?;
    let mut e = api::entropy();
    let mint = || Failure(EX_SOFTWARE, "the CSPRNG failed".into());
    let console_id = ConsoleId::generate(&mut e).map_err(|_| mint())?;
    let realm = RealmId::generate(&mut e).map_err(|_| mint())?;
    let principal_id = PrincipalId::generate(&mut e).map_err(|_| mint())?;
    let credential_id = CredentialId::generate(&mut e).map_err(|_| mint())?;
    ConsoleStore::create(
        state_dir,
        Identity {
            role: ROLE_PDK,
            console_id,
            realm,
        },
        Admin {
            principal_id,
            login,
            credential_id,
            verifier,
            generation: CredentialGeneration::FIRST,
            must_change: false,
            state: CredentialState::Active,
        },
    )
    .map_err(|e| store_failure(&e))?;
    tracing::info!(
        f.console_id = %console_id.to_text(),
        f.principal_id = %principal_id.to_text(),
        "console initialised with its first administrator"
    );
    Ok((console_id, principal_id))
}

#[derive(Debug)]
struct Fixed(Arc<CertifiedKey>);

impl NodeCertSource for Fixed {
    fn current(&self) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

/// The system clock as (seconds, milliseconds): the leaf's validity and the sessions' displayed times only. The console
/// has no SEAM-06 trusted time yet; a wrong clock can only make clients refuse the leaf, never accept a wrong one, and
/// session expiry runs on the monotonic clock.
fn now_unix() -> (u64, u64) {
    #[allow(
        clippy::disallowed_methods,
        reason = "WP-D0-10 slice 1: the console.api leaf's notBefore and display times; no SEAM-06 trusted time in the console yet"
    )]
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    (
        d.as_secs(),
        u64::try_from(d.as_millis()).unwrap_or(u64::MAX),
    )
}

/// `--name` as a certificate SAN and the console's public name (SEAM-23 §3.1): an IP address, or a DNS name of
/// lowercase LDH labels (1-63 bytes each, at most 253 in all, no leading or trailing `-`). `None` otherwise.
pub(crate) fn public_name(name: &str, port: u16) -> Option<(MgmtSan, api::PublicName)> {
    let (san, host) = if let Ok(ip) = name.parse::<std::net::IpAddr>() {
        let host = if ip.is_ipv6() {
            format!("[{ip}]")
        } else {
            ip.to_string()
        };
        (MgmtSan::Ip(ip), host)
    } else {
        let label = |l: &str| {
            (1..=63).contains(&l.len())
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        };
        if name.len() > 253 || !name.split('.').all(label) {
            return None;
        }
        (MgmtSan::Dns(name.to_owned()), name.to_owned())
    };
    let identity = match &san {
        MgmtSan::Ip(ip) => ip.to_string(),
        MgmtSan::Dns(d) => d.clone(),
    };
    let origin = format!("https://{host}:{port}");
    Some((san, api::PublicName { identity, origin }))
}

/// Everything `serve` needs before it binds: the console and the TLS configuration. Writes the certificate to pin.
pub(crate) fn prepare(
    state_dir: &Path,
    listen: SocketAddr,
    name: Option<&str>,
    policy: PasswordPolicy,
) -> Result<(Arc<api::Console>, Arc<rustls::ServerConfig>), Failure> {
    let (name_san, public) = public_name(name.unwrap_or("localhost"), listen.port())
        .ok_or_else(|| Failure(EX_USAGE, "--name is not a DNS name or an IP address".into()))?;
    let store = ConsoleStore::open(state_dir).map_err(|e| store_failure(&e))?;
    let keys: Arc<dyn ServiceKeyStore + Send + Sync> =
        Arc::new(FileKeyStore::open(state_dir.join(KEYS_DIR)).map_err(|e| key_failure(&e))?);
    let (now_s, now_ms) = now_unix();
    let mut sans = vec![MgmtSan::Dns("localhost".to_owned())];
    if !listen.ip().is_unspecified() {
        sans.push(MgmtSan::Ip(listen.ip()));
    }
    if !sans.contains(&name_san) {
        sans.push(name_san);
    }
    let tls_err = |what: &str| Failure(EX_SOFTWARE, format!("console.api TLS: {what}"));
    let cert = issue_console_tls_cert(
        keys.as_ref(),
        TLS_KEY,
        &store.identity().console_id,
        &sans,
        IssueTime(now_s),
    )
    .map_err(|_| tls_err("the certificate could not be issued"))?;
    // the pin a client trusts: replaced atomically, never half-written
    let tmp = state_dir.join(format!("{TLS_CERT_FILE}.tmp"));
    std::fs::write(&tmp, cert.cert.as_ref())
        .and_then(|()| std::fs::rename(&tmp, state_dir.join(TLS_CERT_FILE)))
        .map_err(|e| Failure(EX_IOERR, format!("certificate file: {}", e.kind())))?;
    let key = KeyStoreTlsKey::new(Arc::clone(&keys), TLS_KEY).map_err(|e| key_failure(&e))?;
    let ck = CertifiedKey::new(vec![cert.cert], Arc::new(key));
    ck.keys_match()
        .map_err(|_| tls_err("the certificate is not the stored key's"))?;
    let mut cfg = server_config(
        TlsPolicyId::Console,
        ServerIdentity::Node(Arc::new(Fixed(Arc::new(ck)))),
    )
    .map_err(|_| tls_err("the tls.console configuration was refused"))?;
    // this server speaks HTTP/1.1 only (the tls.console row allows narrowing the ALPN list)
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let console = api::Console::new(store, policy, now_ms, public).ok_or_else(|| {
        Failure(
            EX_SOFTWARE,
            "the CSPRNG or the login verifier failed".into(),
        )
    })?;
    Ok((Arc::new(console), Arc::new(cfg)))
}

fn serve(state_dir: &Path, listen: SocketAddr, name: Option<&str>) -> Result<(), Failure> {
    let (console, cfg) = prepare(state_dir, listen, name, PasswordPolicy::DEFAULT)?;
    let rt = nv_stx_runtime::service::build_runtime(&nv_stx_runtime::service::RuntimeSpec::new(
        "nv-stx-console",
    ))
    .map_err(|_| Failure(EX_SOFTWARE, "the runtime could not be built".into()))?;
    rt.block_on(async move {
        let listener = tokio::net::TcpListener::bind(listen)
            .await
            .map_err(|e| Failure(EX_IOERR, format!("console.api bind {listen}: {}", e.kind())))?;
        tracing::info!(f.listen = %listen, "console.api serving (tls.console)");
        api::serve(listener, tokio_rustls::TlsAcceptor::from(cfg), console).await;
        Ok(())
    })
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut stdout = std::io::stdout();
    let mut stderr = std::io::stderr();
    let Some(cmd) = parse(&args) else {
        let _ = writeln!(stderr, "{USAGE}");
        return ExitCode::from(EX_USAGE);
    };
    let result = match cmd {
        Command::Version => {
            let _ = writeln!(stdout, "nv-stx-console {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Command::Init { state_dir, admin } => {
            let mut line = String::new();
            match std::io::stdin().lock().read_line(&mut line) {
                Ok(_) => {
                    let password = line.strip_suffix('\n').unwrap_or(&line);
                    let password = password.strip_suffix('\r').unwrap_or(password);
                    init(
                        &state_dir,
                        &admin,
                        password.as_bytes(),
                        PasswordPolicy::DEFAULT,
                    )
                    .map(|(console, principal)| {
                        let _ = writeln!(stdout, "console_id {}", console.to_text());
                        let _ = writeln!(stdout, "admin {}", principal.to_text());
                    })
                }
                Err(e) => Err(Failure(EX_IOERR, format!("stdin: {}", e.kind()))),
            }
        }
        Command::Serve {
            state_dir,
            listen,
            name,
        } => serve(&state_dir, listen, name.as_deref()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure(code, msg)) => {
            let _ = writeln!(stderr, "nv-stx-console: {msg}");
            ExitCode::from(code)
        }
    }
}

#[cfg(test)]
mod tests;
