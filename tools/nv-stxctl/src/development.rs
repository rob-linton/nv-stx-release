//! `nv-stxctl development enable|disable|rotate-mk|requalify|status` (S1.8 task 2; rotate-mk and requalify S5.5; SEAM-17 §3.18.2, §3.24.2; SEAM-19 §3.21, OD-DEP-13).
//!
//! ```text
//! sudo nv-stxctl development enable --data-area <ref> --reason <text> [--socket <path>]
//! sudo nv-stxctl development disable --reason <text> [--socket <path>]
//! sudo nv-stxctl development status [--socket <path>]
//! ```
//!
//! - `enable` and `disable` go only to `agent.admin.local` (`/run/nv-stx/agent/admin.sock`, root-only 0600);
//!   `status` goes to `agent.mgmt.local` (`/run/nv-stx/agent/mgmt.sock`). There is no remote form (SEAM-17 INV-MGT-23).
//! - The agent decides from the socket's peer uid; the CLI asserts nothing about itself and carries no secret.
//! - One `Idempotency-Key` per invocation (SEAM-20 §3.16).
//! - The answer's body (the development-mode view, or the problem document) is printed on stdout.
//! - Exit codes (SEAM-20 §3.26): 0 for 202 (enable, disable) and 200 (status); a problem exits by its kind and
//!   effect; no connection is 13; usage is 2.

use std::io::Write;
use std::path::PathBuf;

use crate::local::{EXIT_INTERNAL, EXIT_TRANSPORT, exchange, idempotency_key};
use crate::remote::{EXIT_USAGE, problem_exit};

/// The usage lines.
pub(crate) const USAGE: &str =
    "usage: nv-stxctl development enable --data-area <ref> --reason <text> [--socket <path>]
       nv-stxctl development disable --reason <text> [--socket <path>]
       nv-stxctl development rotate-mk --reason <text> [--socket <path>]
       nv-stxctl development requalify --reason <text> [--socket <path>]
       nv-stxctl development status [--socket <path>]";
/// `agent.admin.local` (SEAM-12 0x0006, SEAM-19 §3.9).
pub(crate) const ADMIN_SOCKET: &str = "/run/nv-stx/agent/admin.sock";
/// `agent.mgmt.local` (SEAM-12 0x0002).
pub(crate) const MGMT_SOCKET: &str = "/run/nv-stx/agent/mgmt.sock";
const ENABLE_PATH: &str = "/local/v1/development/enable";
const DISABLE_PATH: &str = "/local/v1/development/disable";
const REQUALIFY_PATH: &str = "/local/v1/development/requalify";
const ROTATE_MK_PATH: &str = "/local/v1/identity/rotate-mk";
const STATUS_PATH: &str = "/local/v1/development";

/// A `development` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Development {
    /// `enable`.
    Enable {
        data_area: String,
        reason: String,
        socket: PathBuf,
    },
    /// `disable`.
    Disable { reason: String, socket: PathBuf },
    /// `requalify` (S5.5): return to production once the agent reads every requirement met; nothing else is sent.
    Requalify { reason: String, socket: PathBuf },
    /// `rotate-mk` (S5.5 slice 2): the SEAM-13 §3.5 `MK` recovery rotation of a production-ineligible node; prints the
    /// new key epoch and `nvfp1:` fingerprint to approve at the verifier, then the agent must restart.
    RotateMk { reason: String, socket: PathBuf },
    /// `status`.
    Status { socket: PathBuf },
}

/// Whether `argv` is a `development` command.
pub(crate) fn is_development(argv: &[&str]) -> bool {
    matches!(argv, ["development", ..])
}

/// The `--flag value` pairs of `rest`, each flag at most once and only from `allowed`.
fn flags<'a>(rest: &[&'a str], allowed: &[&str]) -> Result<Vec<(&'a str, &'a str)>, String> {
    let mut out: Vec<(&str, &str)> = Vec::new();
    let mut it = rest.iter();
    while let Some(flag) = it.next() {
        if !allowed.contains(flag) {
            return Err(format!("unexpected argument {flag:?}"));
        }
        let value = it
            .next()
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("{flag} needs a value"))?;
        if out.iter().any(|(f, _)| f == flag) {
            return Err(format!("{flag} given twice"));
        }
        out.push((flag, value));
    }
    Ok(out)
}

fn take(f: &[(&str, &str)], name: &str) -> Option<String> {
    f.iter()
        .find(|(k, _)| *k == name)
        .map(|(_, v)| (*v).to_owned())
}

/// Parses `development ...`.
///
/// # Errors
/// A usage message.
pub(crate) fn parse_argv(argv: &[&str]) -> Result<Development, String> {
    match argv {
        ["development", "enable", rest @ ..] => {
            let f = flags(rest, &["--data-area", "--reason", "--socket"])?;
            Ok(Development::Enable {
                data_area: take(&f, "--data-area")
                    .ok_or_else(|| "--data-area <ref> is required".to_owned())?,
                reason: take(&f, "--reason")
                    .ok_or_else(|| "--reason <text> is required".to_owned())?,
                socket: PathBuf::from(take(&f, "--socket").unwrap_or_else(|| ADMIN_SOCKET.into())),
            })
        }
        ["development", "disable", rest @ ..] => {
            let f = flags(rest, &["--reason", "--socket"])?;
            Ok(Development::Disable {
                reason: take(&f, "--reason")
                    .ok_or_else(|| "--reason <text> is required".to_owned())?,
                socket: PathBuf::from(take(&f, "--socket").unwrap_or_else(|| ADMIN_SOCKET.into())),
            })
        }
        ["development", "requalify", rest @ ..] => {
            let f = flags(rest, &["--reason", "--socket"])?;
            Ok(Development::Requalify {
                reason: take(&f, "--reason")
                    .ok_or_else(|| "--reason <text> is required".to_owned())?,
                socket: PathBuf::from(take(&f, "--socket").unwrap_or_else(|| ADMIN_SOCKET.into())),
            })
        }
        ["development", "rotate-mk", rest @ ..] => {
            let f = flags(rest, &["--reason", "--socket"])?;
            Ok(Development::RotateMk {
                reason: take(&f, "--reason")
                    .ok_or_else(|| "--reason <text> is required".to_owned())?,
                socket: PathBuf::from(take(&f, "--socket").unwrap_or_else(|| ADMIN_SOCKET.into())),
            })
        }
        ["development", "status", rest @ ..] => {
            let f = flags(rest, &["--socket"])?;
            Ok(Development::Status {
                socket: PathBuf::from(take(&f, "--socket").unwrap_or_else(|| MGMT_SOCKET.into())),
            })
        }
        _ => Err("expected `development enable|disable|rotate-mk|requalify|status`".to_owned()),
    }
}

/// The request bytes of `d` (a POST carries `key`).
pub(crate) fn request(d: &Development, key: &str) -> Result<Vec<u8>, String> {
    let (path, body) = match d {
        Development::Enable {
            data_area, reason, ..
        } => (
            ENABLE_PATH,
            serde_json::json!({ "disposable_data_area": data_area, "reason": reason }),
        ),
        Development::Disable { reason, .. } => {
            (DISABLE_PATH, serde_json::json!({ "reason": reason }))
        }
        Development::Requalify { reason, .. } => {
            (REQUALIFY_PATH, serde_json::json!({ "reason": reason }))
        }
        Development::RotateMk { reason, .. } => {
            (ROTATE_MK_PATH, serde_json::json!({ "reason": reason }))
        }
        Development::Status { .. } => {
            return Ok(format!(
                "GET {STATUS_PATH} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n"
            )
            .into_bytes());
        }
    };
    let body = serde_json::to_vec(&body).map_err(|e| e.to_string())?;
    let mut out = format!(
        "POST {path} HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/json\r\n\
         idempotency-key: {key}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(&body);
    Ok(out)
}

/// Runs `d`.
pub(crate) fn run(d: &Development, out: &mut impl Write, err: &mut impl Write) -> u8 {
    let key = match idempotency_key() {
        Ok(k) => k,
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {e}");
            return EXIT_USAGE;
        }
    };
    let Ok(req) = request(d, &key) else {
        return EXIT_INTERNAL;
    };
    let (socket, ok) = match d {
        Development::Enable { socket, .. }
        | Development::Disable { socket, .. }
        | Development::Requalify { socket, .. }
        | Development::RotateMk { socket, .. } => (socket, 202),
        Development::Status { socket } => (socket, 200),
    };
    match exchange(socket, &req) {
        Ok((status, body)) => {
            let _ = out.write_all(&body);
            let _ = writeln!(out);
            if status == ok {
                0
            } else {
                let _ = writeln!(err, "HTTP {status}");
                problem_exit(&body)
            }
        }
        Err(e) => {
            let _ = writeln!(err, "nv-stxctl: {}: {e}", socket.display());
            EXIT_TRANSPORT
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn development_parses_each_verb_with_its_socket() {
        assert_eq!(
            parse_argv(&[
                "development",
                "enable",
                "--data-area",
                "kingston1tb/dev",
                "--reason",
                "plugin work"
            ])
            .unwrap(),
            Development::Enable {
                data_area: "kingston1tb/dev".into(),
                reason: "plugin work".into(),
                socket: PathBuf::from(ADMIN_SOCKET),
            }
        );
        assert_eq!(
            parse_argv(&[
                "development",
                "disable",
                "--reason",
                "done",
                "--socket",
                "/tmp/a"
            ])
            .unwrap(),
            Development::Disable {
                reason: "done".into(),
                socket: PathBuf::from("/tmp/a"),
            }
        );
        assert_eq!(
            parse_argv(&["development", "status"]).unwrap(),
            Development::Status {
                socket: PathBuf::from(MGMT_SOCKET),
            }
        );
        assert!(is_development(&["development"]) && !is_development(&["node", "claim"]));
    }

    #[test]
    fn development_refuses_missing_duplicate_and_unknown_arguments() {
        for bad in [
            &["development"][..],
            &["development", "enable", "--reason", "r"],
            &["development", "enable", "--data-area", "a"],
            &[
                "development",
                "enable",
                "--data-area",
                "a",
                "--reason",
                "r",
                "--reason",
                "s",
            ],
            &["development", "disable"],
            &[
                "development",
                "disable",
                "--reason",
                "r",
                "--data-area",
                "a",
            ],
            &["development", "status", "--reason", "r"],
            &["development", "disable", "--reason", ""],
            &["development", "remote", "--endpoint", "https://x"],
        ] {
            assert!(parse_argv(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_requests_carry_the_route_the_key_and_the_body() {
        let e = Development::Enable {
            data_area: "a".into(),
            reason: "r".into(),
            socket: PathBuf::from(ADMIN_SOCKET),
        };
        let r = String::from_utf8(request(&e, "ik_X").unwrap()).unwrap();
        assert!(
            r.starts_with("POST /local/v1/development/enable HTTP/1.1\r\n"),
            "{r}"
        );
        assert!(r.contains("idempotency-key: ik_X\r\n"));
        let (_, body) = r.split_once("\r\n\r\n").unwrap();
        let v: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"disposable_data_area": "a", "reason": "r"})
        );
        let s = String::from_utf8(
            request(
                &Development::Status {
                    socket: PathBuf::from(MGMT_SOCKET),
                },
                "ik_X",
            )
            .unwrap(),
        )
        .unwrap();
        assert!(s.starts_with("GET /local/v1/development HTTP/1.1\r\n"));
        assert!(!s.contains("content-length") && !s.contains("idempotency-key"));
    }

    // S5.5 slice 2: `rotate-mk` sends a reason only, to the admin socket's identity route; no key material is sent
    #[test]
    fn rotate_mk_parses_and_sends_a_reason_only() {
        let d = parse_argv(&["development", "rotate-mk", "--reason", "dev exit"]).unwrap();
        assert_eq!(
            d,
            Development::RotateMk {
                reason: "dev exit".into(),
                socket: PathBuf::from(ADMIN_SOCKET),
            }
        );
        let r = String::from_utf8(request(&d, "ik_Z").unwrap()).unwrap();
        assert!(
            r.starts_with("POST /local/v1/identity/rotate-mk HTTP/1.1\r\n"),
            "{r}"
        );
        let (_, body) = r.split_once("\r\n\r\n").unwrap();
        let v: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(v, serde_json::json!({"reason": "dev exit"}));
        // DENY: no reason, an empty one, or a flag that would carry a key or fingerprint
        for bad in [
            &["development", "rotate-mk"][..],
            &["development", "rotate-mk", "--reason", ""],
            &[
                "development",
                "rotate-mk",
                "--reason",
                "r",
                "--fingerprint",
                "nvfp1:x",
            ],
        ] {
            assert!(parse_argv(bad).is_err(), "{bad:?}");
        }
    }

    // S5.5: `requalify` sends a reason only, to the admin socket; every requirement is the agent's live reading
    #[test]
    fn requalify_parses_and_sends_a_reason_only() {
        let d = parse_argv(&["development", "requalify", "--reason", "signed core back"]).unwrap();
        assert_eq!(
            d,
            Development::Requalify {
                reason: "signed core back".into(),
                socket: PathBuf::from(ADMIN_SOCKET),
            }
        );
        let r = String::from_utf8(request(&d, "ik_Y").unwrap()).unwrap();
        assert!(
            r.starts_with("POST /local/v1/development/requalify HTTP/1.1\r\n"),
            "{r}"
        );
        assert!(r.contains("idempotency-key: ik_Y\r\n"));
        let (_, body) = r.split_once("\r\n\r\n").unwrap();
        let v: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(v, serde_json::json!({"reason": "signed core back"}));
        // DENY: no reason, an empty one, or a flag that would carry a requirement
        for bad in [
            &["development", "requalify"][..],
            &["development", "requalify", "--reason", ""],
            &[
                "development",
                "requalify",
                "--reason",
                "r",
                "--credentials-rotated",
                "true",
            ],
        ] {
            assert!(parse_argv(bad).is_err(), "{bad:?}");
        }
    }
}
