//! The console authority (WP-D1-14 slice 1; SEAM-17 §3.24.1 `--authority` and nv-stx3's S7-R8/R9 rulings of
//! 8 November 2026; SEAM-23 §3.23 and OD-CON-12 (a)): the workstation CLI against the console API.
//!
//! `nv-stxctl [--profile <name>] [--authority console] [--endpoint https://<host>[:<port>]] [--pin sha256:<hex>]
//! [--token-file <path>] [--output table|json] console devices list`
//!
//! - `console devices list`: `GET /v1/system/registered-devices`, the console's registry.
//! - `--pin` (or a console profile's `pin`) is `sha256:` and 64 lowercase hex digits: the SHA-256 of the console's
//!   TLS anchor certificate DER, the `ca_sha256` that `nv-stx-console pin` prints and a card registers (SEAM-23
//!   §3.4.1), never an SPKI hash. The connection is verified only by SEAM-13's `console_client_config`: TLS 1.3, the
//!   pinned anchor the only root (no OS trust store, no disabled verification), the leaf chaining to it, valid now and
//!   for the endpoint's host. A wrong pin fails the handshake before any request byte is written.
//! - The authority is fixed before any connection ([`crate::profile::parse`]): a console verb runs only at console
//!   authority and a node verb only at node authority; `--ca-file` (a node's `MK`) is refused here. With no profile,
//!   `--authority console --endpoint … --pin …` works on flags alone; without a pin there is no console connection.
//! - Tokens follow S7-R3: `--token-file`, else the profile's `<name>.token` in the state directory, read by
//!   [`load_token`] (a regular 0600 file the caller owns, never a link). An explicit `--endpoint` or `--pin` retargets,
//!   so the profile's token is not sent unless `--token-file` names one. A token is never on argv and never printed.
//! - Output and exit codes are the node grammar's (SEAM-20 §3.26): 0 for a 2xx, a problem by its kind and effect, 13
//!   when no verified connection was made, 2 for usage.

use std::io::Write;
use std::path::PathBuf;

use nv_stx_identity::tls::console::{ConsolePin, console_client_config};
use nv_stx_mgmt_api::health::get_request;

use crate::remote::{
    EXIT_INTERNAL, EXIT_USAGE, Output, OwnerCheck, exchange_over, load_token, output,
    parse_endpoint, problem_exit, transport_exit,
};

/// The console registry (SEAM-23 §3.13).
const REGISTERED_DEVICES_PATH: &str = "/v1/system/registered-devices";
/// The `User-Agent`.
const USER_AGENT: &str = concat!("nv-stxctl/", env!("CARGO_PKG_VERSION"));

/// A console-authority command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConsoleCommand {
    /// `console devices list`: `GET /v1/system/registered-devices`.
    DevicesList,
}

/// One console-authority invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConsoleRemote {
    /// The endpoint host (a name or an IP literal, without brackets); also the identity the leaf must be valid for.
    pub(crate) host: String,
    /// The endpoint port.
    pub(crate) port: u16,
    /// SHA-256 of the console's TLS anchor certificate.
    pub(crate) anchor: [u8; 32],
    /// The console session's access token, in a 0600 file.
    pub(crate) token_file: Option<PathBuf>,
    /// The command.
    pub(crate) command: ConsoleCommand,
    /// `--output`.
    pub(crate) output: Output,
}

/// What a console profile supplies (S7-R2): each value is used only when its flag is absent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ConsoleFallback {
    /// The profile's `endpoint`.
    pub(crate) endpoint: Option<String>,
    /// The profile's `pin`.
    pub(crate) pin: Option<[u8; 32]>,
    /// The profile's token file (S7-R3), absent when the invocation retargets.
    pub(crate) token_file: Option<PathBuf>,
    /// The profile's `output`.
    pub(crate) output: Option<Output>,
}

/// A pin: exactly `sha256:` and 64 lowercase hex digits (S7-R8); `None` for anything else.
pub(crate) fn parse_pin(s: &str) -> Option<[u8; 32]> {
    let hex = s.strip_prefix("sha256:")?;
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut out = [0u8; 32];
    for (o, pair) in out.iter_mut().zip(hex.as_bytes().chunks(2)) {
        *o = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

/// A pin as `sha256:<hex>`.
pub(crate) fn pin_text(pin: &[u8; 32]) -> String {
    let hex: String = pin.iter().map(|x| format!("{x:02x}")).collect();
    format!("sha256:{hex}")
}

/// Parses argv (without the program name, `--profile` and `--authority`, which [`crate::profile::parse`] took),
/// taking each value a flag does not give from `fb`.
///
/// # Errors
/// A usage message, naming a key and never a pin or token value.
pub(crate) fn parse_argv_with(
    argv: &[&str],
    fb: &ConsoleFallback,
) -> Result<ConsoleRemote, String> {
    let (mut endpoint, mut pin, mut token_file, mut output_flag) = (None, None, None, None);
    let mut it = argv.iter();
    let mut words = Vec::new();
    while let Some(&a) = it.next() {
        let slot = match a {
            "--endpoint" => &mut endpoint,
            "--pin" => &mut pin,
            "--token-file" => &mut token_file,
            "--output" => &mut output_flag,
            "--ca-file" => {
                return Err(
                    "--ca-file pins a node's MK: the console is pinned by --pin sha256:<anchor>"
                        .to_owned(),
                );
            }
            _ if a.starts_with("--") => {
                return Err(format!("{a} does not apply at console authority"));
            }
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
    let command = match words.as_slice() {
        ["console", "devices", "list"] => ConsoleCommand::DevicesList,
        _ => {
            return Err(
                "console authority serves `console devices list` only; node verbs need node authority"
                    .to_owned(),
            );
        }
    };
    let endpoint = endpoint
        .or(fb.endpoint.as_deref())
        .ok_or("--endpoint is required")?;
    let (host, port) = parse_endpoint(endpoint)
        .ok_or_else(|| format!("--endpoint {endpoint} is not https://host[:port]"))?;
    // S7-R8: no pin, no console connection (never a fallback to system roots)
    let anchor = match pin {
        Some(p) => parse_pin(p).ok_or("--pin must be sha256:<64 lowercase hex digits>")?,
        None => fb
            .pin
            .ok_or("--pin is required at console authority (sha256:<ca_sha256>)")?,
    };
    let output = match output_flag.map(output).transpose()? {
        Some(o) => o,
        None => fb.output.unwrap_or_default(),
    };
    Ok(ConsoleRemote {
        host,
        port,
        anchor,
        token_file: token_file
            .map(PathBuf::from)
            .or_else(|| fb.token_file.clone()),
        command,
        output,
    })
}

/// Runs `c`, the token file's owner checked by `owned`.
pub(crate) fn run(
    c: &ConsoleRemote,
    owned: &OwnerCheck,
    out: &mut impl Write,
    err: &mut impl Write,
) -> u8 {
    let token = match c
        .token_file
        .as_deref()
        .map(|p| load_token(p, owned))
        .transpose()
    {
        Ok(t) => t,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return EXIT_USAGE;
        }
    };
    let host = if c.host.contains(':') {
        format!("[{}]:{}", c.host, c.port)
    } else {
        format!("{}:{}", c.host, c.port)
    };
    let target = match c.command {
        ConsoleCommand::DevicesList => REGISTERED_DEVICES_PATH,
    };
    let Ok(req) = get_request(target, &host, token.as_deref(), USER_AGENT) else {
        let _ = writeln!(err, "nv-stxctl: {host}: not a valid request");
        return EXIT_USAGE;
    };
    // SEAM-23 INV-CON-13: the console is authenticated only by the pinned anchor and the endpoint's name
    let pin = ConsolePin {
        anchor_sha256: c.anchor,
        spki_sha256: None,
        identity: c.host.clone(),
    };
    let cfg = match console_client_config(pin) {
        Ok(cfg) => cfg,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return EXIT_INTERNAL;
        }
    };
    match exchange_over(&c.host, c.port, cfg, &[req.as_bytes()]) {
        Ok((status, body)) => {
            let _ = writeln!(
                err,
                "console {host} (verified: console-tls-v1, anchor {})",
                pin_text(&c.anchor)
            );
            if !body.is_empty() {
                let _ = out.write_all(&body);
                if c.output == Output::Table {
                    let _ = writeln!(out);
                }
            }
            if (200..300).contains(&status) {
                0
            } else {
                let _ = writeln!(err, "HTTP {status}");
                problem_exit(&body)
            }
        }
        Err(f) => {
            let what = if f.sent {
                "no response"
            } else {
                "no verified connection"
            };
            let _ = writeln!(err, "nv-stxctl: {host}: {what}: {}", f.msg);
            // a read: nothing changes whether or not it arrived
            transport_exit(&f, false)
        }
    }
}

#[cfg(test)]
mod tests;
